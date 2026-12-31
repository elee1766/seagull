#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_ring_internal.h"

#include <time.h>

#define SG_AIO_MAX_EVENTS 64

/* ---- Raw Linux kernel AIO syscall wrappers (zero libaio dependency) ---- */

static inline int sys_io_setup(unsigned nr_events, aio_context_t *ctx_idp) {
    long r = syscall(__NR_io_setup, nr_events, ctx_idp);
    return (r < 0) ? -errno : (int)r;
}

static inline int sys_io_destroy(aio_context_t ctx_id) {
    long r = syscall(__NR_io_destroy, ctx_id);
    return (r < 0) ? -errno : (int)r;
}

static inline int sys_io_submit(aio_context_t ctx_id, long nr, struct iocb **iocbpp) {
    long r = syscall(__NR_io_submit, ctx_id, nr, iocbpp);
    return (r < 0) ? -errno : (int)r;
}

static inline int sys_io_getevents(aio_context_t ctx_id, long min_nr, long nr,
                                   struct io_event *events, struct timespec *timeout) {
    long r = syscall(__NR_io_getevents, ctx_id, min_nr, nr, events, timeout);
    return (r < 0) ? -errno : (int)r;
}

static inline int sys_io_cancel(aio_context_t ctx_id, struct iocb *iocb, struct io_event *result) {
    long r = syscall(__NR_io_cancel, ctx_id, iocb, result);
    return (r < 0) ? -errno : (int)r;
}

static inline uint64_t aio_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t aio_encode_tag(uint32_t idx, uint32_t gen) {
    return ((uint64_t)gen << 32) | (uint64_t)idx;
}

static inline uint32_t aio_tag_idx(uint64_t tag) {
    return (uint32_t)(tag & 0xffffffffULL);
}

static inline uint32_t aio_tag_gen(uint64_t tag) {
    return (uint32_t)(tag >> 32);
}

typedef struct {
    aio_context_t aio_ctx;
    uint32_t      nr_events;

    /* Staged ops waiting for batched SYS_io_submit */
    uint32_t     *staged;
    uint32_t      staged_len;
    uint32_t      staged_cap;

    /* Reusable scratch pointer array for SYS_io_submit */
    struct iocb **submit_ptrs;
    uint32_t     *submit_idxs;
    uint32_t      submit_cap;
} sg_aio_ctx_t;

/* Probe that kernel supports IOCB_CMD_POLL (Linux 4.19+, Seastar linux-aio backend). */
static bool aio_probe_poll_support(aio_context_t aio_ctx) {
    int p[2] = {-1, -1};
    if (pipe2(p, O_NONBLOCK | O_CLOEXEC) < 0) {
        return false;
    }
    uint8_t b = 1u;
    if (write(p[1], &b, 1) != 1) {
        close(p[0]);
        close(p[1]);
        return false;
    }
    struct iocb cb;
    memset(&cb, 0, sizeof(cb));
    cb.aio_data = 0x5347504FULL;
    cb.aio_lio_opcode = IOCB_CMD_POLL;
    cb.aio_fildes = (uint32_t)p[0];
    cb.aio_buf = (uint64_t)POLLIN;
    struct iocb *cbp = &cb;
    int rc = sys_io_submit(aio_ctx, 1, &cbp);
    if (rc == 1) {
        struct io_event ev;
        struct timespec ts = {0, 100000000};
        (void)sys_io_getevents(aio_ctx, 1, 1, &ev, &ts);
    }
    close(p[0]);
    close(p[1]);
    return rc == 1;
}

int32_t sg_aio_init(sg_shard_ring_t *s, uint32_t sq_entries) {
    int32_t rc = sg_soft_init(s, sq_entries);
    if (rc < 0) {
        return rc;
    }
    sg_aio_ctx_t *ctx = (sg_aio_ctx_t *)calloc(1, sizeof(sg_aio_ctx_t));
    if (ctx == NULL) {
        return -ENOMEM;
    }
    uint32_t nr = (sq_entries < 128u) ? 512u : (sq_entries * 4u);
    if (nr > 8192u) nr = 8192u;
    ctx->nr_events = nr;

    int sret = sys_io_setup(nr, &ctx->aio_ctx);
    if (sret < 0) {
        free(ctx);
        return (int32_t)sret;
    }
    if (!aio_probe_poll_support(ctx->aio_ctx)) {
        (void)sys_io_destroy(ctx->aio_ctx);
        free(ctx);
        return -EOPNOTSUPP;
    }

    ctx->staged_cap = s->op_cap;
    ctx->staged = (uint32_t *)malloc(ctx->staged_cap * sizeof(uint32_t));
    ctx->submit_cap = s->op_cap;
    ctx->submit_ptrs = (struct iocb **)malloc(ctx->submit_cap * sizeof(struct iocb *));
    ctx->submit_idxs = (uint32_t *)malloc(ctx->submit_cap * sizeof(uint32_t));
    if (ctx->staged == NULL || ctx->submit_ptrs == NULL || ctx->submit_idxs == NULL) {
        free(ctx->staged);
        free(ctx->submit_ptrs);
        free(ctx->submit_idxs);
        (void)sys_io_destroy(ctx->aio_ctx);
        free(ctx);
        return -ENOMEM;
    }

    s->backend_ctx = ctx;
    return 0;
}

void sg_aio_destroy(sg_shard_ring_t *s) {
    sg_aio_ctx_t *ctx = (sg_aio_ctx_t *)s->backend_ctx;
    if (ctx != NULL) {
        /* io_destroy cancels and waits for all in-flight kernel iocbs before returning */
        (void)sys_io_destroy(ctx->aio_ctx);
        free(ctx->staged);
        free(ctx->submit_ptrs);
        free(ctx->submit_idxs);
        free(ctx);
        s->backend_ctx = NULL;
    }
    sg_soft_destroy(s);
}

int32_t sg_aio_enqueue_op(sg_shard_ring_t *s, uint32_t op_idx) {
    sg_aio_ctx_t *ctx = (sg_aio_ctx_t *)s->backend_ctx;
    if (ctx->staged_len >= ctx->staged_cap) {
        sg_op_free(s, op_idx);
        return -EAGAIN;
    }
    ctx->staged[ctx->staged_len++] = op_idx;
    return 0;
}

static void aio_prep_iocb(sg_shard_ring_t *s, uint32_t idx, sg_pending_op_t *op) {
    memset(&op->aio_cb, 0, sizeof(op->aio_cb));
    op->aio_cb.aio_data = aio_encode_tag(idx, op->gen);
    op->aio_cb.aio_fildes = (uint32_t)op->fd;

    if (op->kind == SG_OP_DISK_READ) {
        op->aio_cb.aio_lio_opcode = IOCB_CMD_PREAD;
        op->aio_cb.aio_buf = (uint64_t)(uintptr_t)(s->dma_arena + (size_t)op->dma_id * (size_t)s->dma_size);
        op->aio_cb.aio_nbytes = op->len;
        op->aio_cb.aio_offset = (int64_t)op->file_off;
    } else if (op->kind == SG_OP_DISK_WRITE) {
        op->aio_cb.aio_lio_opcode = IOCB_CMD_PWRITE;
        op->aio_cb.aio_buf = (uint64_t)(uintptr_t)(s->dma_arena + (size_t)op->dma_id * (size_t)s->dma_size);
        op->aio_cb.aio_nbytes = op->len;
        op->aio_cb.aio_offset = (int64_t)op->file_off;
    } else if (op->kind == SG_OP_FSYNC) {
        op->aio_cb.aio_lio_opcode = op->datasync ? IOCB_CMD_FDSYNC : IOCB_CMD_FSYNC;
    } else {
        /* Network / splice / poll readiness via Seastar's IOCB_CMD_POLL trick */
        op->aio_cb.aio_lio_opcode = IOCB_CMD_POLL;
        op->aio_cb.aio_buf = (uint64_t)(op->poll_mask | POLLERR | POLLHUP);
    }
}

static void aio_submit_single_fallback(sg_shard_ring_t *s, sg_aio_ctx_t *ctx, uint32_t idx) {
    sg_pending_op_t *op = &s->ops[idx];
    struct iocb *cbp = &op->aio_cb;
    int rc = sys_io_submit(ctx->aio_ctx, 1, &cbp);
    if (rc == 1) {
        op->in_kernel = 1u;
        return;
    }
    /* tmpfs / non-aio_fsync filesystems return -EINVAL for IOCB_CMD_FDSYNC/FSYNC */
    if (op->kind == SG_OP_FSYNC && (rc == -EINVAL || rc == -EOPNOTSUPP)) {
        int frc;
        do {
            frc = op->datasync ? fdatasync(op->fd) : fsync(op->fd);
        } while (frc < 0 && errno == EINTR);
        sg_cqe_push(s, op->target_ring, op->user_data, (frc < 0) ? -errno : 0, 0u, 0u);
        sg_op_free(s, idx);
        return;
    }
    sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)rc, 0u, 0u);
    sg_op_free(s, idx);
}

static int32_t aio_flush_staged(sg_shard_ring_t *s, sg_aio_ctx_t *ctx) {
    uint32_t n = ctx->staged_len;
    ctx->staged_len = 0u;
    uint32_t n_sub = 0u;

    for (uint32_t i = 0; i < n; i++) {
        uint32_t idx = ctx->staged[i];
        if (idx >= s->op_cap || !s->ops[idx].active || s->ops[idx].zombie || s->ops[idx].in_kernel) {
            continue;
        }
        sg_pending_op_t *op = &s->ops[idx];
        bool is_disk = (op->kind == SG_OP_DISK_READ ||
                        op->kind == SG_OP_DISK_WRITE ||
                        op->kind == SG_OP_FSYNC);
        if (!is_disk) {
            bool rearm = false;
            (void)sg_exec_net_op(s, op, 0u, false, &rearm);
            if (!rearm) {
                sg_op_free(s, idx);
                continue;
            }
        }
        aio_prep_iocb(s, idx, op);
        ctx->submit_ptrs[n_sub] = &op->aio_cb;
        ctx->submit_idxs[n_sub] = idx;
        n_sub++;
    }

    if (n_sub == 0u) {
        return 0;
    }

    int rc = sys_io_submit(ctx->aio_ctx, (long)n_sub, ctx->submit_ptrs);
    if (rc == (int)n_sub) {
        for (uint32_t i = 0; i < n_sub; i++) {
            s->ops[ctx->submit_idxs[i]].in_kernel = 1u;
        }
        return (int32_t)n_sub;
    }

    uint32_t done = (rc > 0) ? (uint32_t)rc : 0u;
    for (uint32_t i = 0; i < done; i++) {
        s->ops[ctx->submit_idxs[i]].in_kernel = 1u;
    }
    for (uint32_t i = done; i < n_sub; i++) {
        aio_submit_single_fallback(s, ctx, ctx->submit_idxs[i]);
    }
    return (int32_t)n_sub;
}

static int32_t aio_reap_kernel(sg_shard_ring_t *s, sg_aio_ctx_t *ctx,
                               long min_nr, struct timespec *ts) {
    struct io_event evs[SG_AIO_MAX_EVENTS];
    int n;
    do {
        n = sys_io_getevents(ctx->aio_ctx, min_nr, SG_AIO_MAX_EVENTS, evs, ts);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return (int32_t)n;
    }

    for (int i = 0; i < n; i++) {
        uint32_t idx = aio_tag_idx(evs[i].data);
        uint32_t gen = aio_tag_gen(evs[i].data);
        if (idx >= s->op_cap || !s->ops[idx].active) {
            continue;
        }
        sg_pending_op_t *op = &s->ops[idx];
        op->in_kernel = 0u;

        if (op->zombie || op->gen != gen) {
            sg_op_free(s, idx);
            continue;
        }

        if (op->kind == SG_OP_DISK_READ || op->kind == SG_OP_DISK_WRITE || op->kind == SG_OP_FSYNC) {
            sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)evs[i].res, 0u, 0u);
            sg_op_free(s, idx);
            continue;
        }

        /* IOCB_CMD_POLL completion: execute non-blocking socket/splice/poll op */
        uint32_t revents = (evs[i].res >= 0) ? (uint32_t)evs[i].res : (uint32_t)POLLERR;
        bool rearm = false;
        (void)sg_exec_net_op(s, op, revents, true, &rearm);
        if (rearm) {
            /* Re-arm one-shot IOCB_CMD_POLL on next flush */
            if (ctx->staged_len < ctx->staged_cap) {
                ctx->staged[ctx->staged_len++] = idx;
            }
        } else {
            sg_op_free(s, idx);
        }
    }
    return (int32_t)n;
}

int32_t sg_aio_cancel(sg_shard_ring_t *s, uint32_t target_ring, uint64_t target_ud, uint64_t cancel_ud) {
    sg_aio_ctx_t *ctx = (sg_aio_ctx_t *)s->backend_ctx;
    int32_t idx = sg_op_find_ud(s, target_ud);
    if (idx >= 0) {
        sg_pending_op_t *op = &s->ops[idx];
        uint32_t op_ring = op->target_ring;
        if (op->in_kernel) {
            struct io_event dummy;
            memset(&dummy, 0, sizeof(dummy));
            int crc = sys_io_cancel(ctx->aio_ctx, &op->aio_cb, &dummy);
            if (crc == 0) {
                op->in_kernel = 0u;
                sg_op_free(s, (uint32_t)idx);
            } else {
                /* Kernel still holds &op->aio_cb; keep slot frozen as zombie until reaped */
                op->zombie = 1u;
                op->gen++;
                if (op->gen == 0u) op->gen = 1u;
            }
        } else {
            sg_op_free(s, (uint32_t)idx);
        }
        sg_cqe_push(s, op_ring, target_ud, -ECANCELED, 0u, 0u);
    }
    sg_cqe_push(s, sg_normalize_target_ring(s, target_ring), cancel_ud, 0, 0u, 0u);
    return 0;
}

int32_t sg_aio_close_fd(sg_shard_ring_t *s, uint32_t target_ring, int32_t fd, bool is_fixed, uint64_t ud) {
    sg_aio_ctx_t *ctx = (sg_aio_ctx_t *)s->backend_ctx;
    int32_t real_fd = sg_resolve_fd(s, fd, is_fixed);
    if (real_fd < 0) {
        return real_fd;
    }
    for (uint32_t i = 0; i < s->op_cap; i++) {
        sg_pending_op_t *op = &s->ops[i];
        if (op->active && !op->zombie && op->fd == real_fd) {
            if (op->in_kernel) {
                struct io_event dummy;
                memset(&dummy, 0, sizeof(dummy));
                if (sys_io_cancel(ctx->aio_ctx, &op->aio_cb, &dummy) == 0) {
                    op->in_kernel = 0u;
                    sg_op_free(s, i);
                } else {
                    op->zombie = 1u;
                    op->gen++;
                    if (op->gen == 0u) op->gen = 1u;
                }
            } else {
                sg_op_free(s, i);
            }
        }
    }
    int rc = close(real_fd);
    sg_cqe_push(s, sg_normalize_target_ring(s, target_ring), ud, (rc < 0) ? -errno : 0, 0u, 0u);
    return 0;
}

int32_t sg_aio_arm_latency_poll(sg_shard_ring_t *s, uint64_t ud) {
    if (!s->enable_latency_ring) {
        return -ENOENT;
    }
    if (sg_cqe_count(s, SG_RING_LATENCY) > 0u) {
        sg_cqe_push(s, SG_RING_MAIN, ud, POLLIN, 0u, 0u);
        return 0;
    }
    s->latency_poll_armed = true;
    s->latency_poll_ud = ud;
    return 0;
}

bool sg_aio_has_cqes(sg_shard_ring_t *s, uint32_t target_ring) {
    uint32_t tr = sg_normalize_target_ring(s, target_ring);
    return sg_cqe_count(s, tr) > 0u;
}

int32_t sg_aio_submit(sg_shard_ring_t *s, uint32_t target_ring) {
    (void)target_ring;
    sg_aio_ctx_t *ctx = (sg_aio_ctx_t *)s->backend_ctx;
    int32_t sub = aio_flush_staged(s, ctx);
    struct timespec zero = {0, 0};
    (void)aio_reap_kernel(s, ctx, 0, &zero);
    if (ctx->staged_len > 0u) {
        (void)aio_flush_staged(s, ctx);
    }
    return sub;
}

int32_t sg_aio_reap(sg_shard_ring_t *s, uint32_t target_ring,
                    sg_sl_u64 out_ud, sg_sl_i32 out_res,
                    sg_sl_u32 out_flags, sg_sl_u16 out_bid) {
    sg_aio_ctx_t *ctx = (sg_aio_ctx_t *)s->backend_ctx;
    uint32_t tr = sg_normalize_target_ring(s, target_ring);
    (void)aio_flush_staged(s, ctx);
    struct timespec zero = {0, 0};
    (void)aio_reap_kernel(s, ctx, 0, &zero);
    if (ctx->staged_len > 0u) {
        (void)aio_flush_staged(s, ctx);
    }
    return sg_cqe_pop_batch(s, tr, out_ud, out_res, out_flags, out_bid);
}

int32_t sg_aio_submit_and_wait(sg_shard_ring_t *s, uint32_t target_ring,
                               uint32_t min_complete, uint64_t timeout_ns,
                               sg_sl_u64 out_ud, sg_sl_i32 out_res,
                               sg_sl_u32 out_flags, sg_sl_u16 out_bid) {
    sg_aio_ctx_t *ctx = (sg_aio_ctx_t *)s->backend_ctx;
    uint32_t tr = sg_normalize_target_ring(s, target_ring);

    (void)aio_flush_staged(s, ctx);
    struct timespec zero = {0, 0};
    (void)aio_reap_kernel(s, ctx, 0, &zero);

    uint64_t deadline = (timeout_ns > 0u) ? (aio_mono_ns() + timeout_ns) : 0u;
    while (min_complete > 0u && sg_cqe_count(s, tr) < min_complete) {
        if (ctx->staged_len > 0u) {
            (void)aio_flush_staged(s, ctx);
            if (sg_cqe_count(s, tr) >= min_complete) {
                break;
            }
        }
        struct timespec ts;
        struct timespec *ts_ptr = NULL;
        if (timeout_ns > 0u) {
            uint64_t now = aio_mono_ns();
            if (now >= deadline) {
                break;
            }
            uint64_t rem = deadline - now;
            ts.tv_sec = (time_t)(rem / 1000000000ULL);
            ts.tv_nsec = (long)(rem % 1000000000ULL);
            ts_ptr = &ts;
        }
        int32_t got = aio_reap_kernel(s, ctx, 1, ts_ptr);
        if (got < 0) {
            return got;
        }
        if (got == 0 && timeout_ns > 0u && aio_mono_ns() >= deadline) {
            break;
        }
    }

    if (ctx->staged_len > 0u) {
        (void)aio_flush_staged(s, ctx);
    }

    int32_t reaped = sg_cqe_pop_batch(s, tr, out_ud, out_res, out_flags, out_bid);
    if (reaped > 0) {
        return reaped;
    }
    if (min_complete > 0u && timeout_ns > 0u) {
        return -ETIME;
    }
    return reaped;
}
