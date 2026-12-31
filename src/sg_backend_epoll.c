#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_ring_internal.h"

#include <pthread.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <time.h>

#define SG_EPOLL_MAX_EVENTS  64
#define SG_DISK_Q_CAP        256u
#define SG_DISK_Q_MASK       (SG_DISK_Q_CAP - 1u)

typedef struct {
    uint32_t op_idx;
    uint32_t target_ring;
    uint8_t  kind;
    uint8_t  datasync;
    int32_t  fd;
    uint8_t *buf;
    uint64_t offset;
    uint32_t len;
    uint64_t user_data;
} sg_disk_job_t;

typedef struct {
    uint32_t op_idx;
    uint32_t target_ring;
    uint64_t user_data;
    int32_t  res;
} sg_disk_done_t;

typedef struct {
    int       epfd;
    int       disk_efd;

    /* Per-fd registered epoll mask (dense direct-indexed by fd) */
    uint32_t *fd_masks;
    uint32_t  fd_cap;

    /* Staged ops waiting for sg_epoll_submit */
    uint32_t *staged;
    uint32_t  staged_len;
    uint32_t  staged_cap;

    /* Lazy-started shard async disk worker thread */
    bool            disk_started;
    bool            disk_stop;
    pthread_t       disk_thread;
    pthread_mutex_t disk_mu;
    pthread_cond_t  disk_cv;
    sg_disk_job_t   disk_jobs[SG_DISK_Q_CAP];
    uint32_t        disk_job_head;
    uint32_t        disk_job_tail;
    sg_disk_done_t  disk_done[SG_DISK_Q_CAP];
    uint32_t        disk_done_head;
    uint32_t        disk_done_tail;
} sg_epoll_ctx_t;

static inline uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint32_t poll_to_epoll(uint32_t pm) {
    uint32_t em = 0u;
    if ((pm & POLLIN)  != 0u) em |= EPOLLIN;
    if ((pm & POLLOUT) != 0u) em |= EPOLLOUT;
    if ((pm & POLLPRI) != 0u) em |= EPOLLPRI;
    return em;
}

static uint32_t epoll_to_poll(uint32_t em) {
    uint32_t pm = 0u;
    if ((em & EPOLLIN)  != 0u) pm |= POLLIN;
    if ((em & EPOLLOUT) != 0u) pm |= POLLOUT;
    if ((em & EPOLLPRI) != 0u) pm |= POLLPRI;
    if ((em & EPOLLERR) != 0u) pm |= POLLERR;
    if ((em & EPOLLHUP) != 0u) pm |= POLLHUP;
    return pm;
}

static bool epoll_ensure_fd_cap(sg_epoll_ctx_t *ctx, int32_t fd) {
    if (fd < 0) return false;
    uint32_t need = (uint32_t)fd + 1u;
    if (need <= ctx->fd_cap) return true;
    uint32_t ncap = ctx->fd_cap ? ctx->fd_cap : 256u;
    while (ncap < need) {
        if (ncap > (1u << 20)) return false;
        ncap *= 2u;
    }
    uint32_t *nm = (uint32_t *)realloc(ctx->fd_masks, (size_t)ncap * sizeof(uint32_t));
    if (nm == NULL) return false;
    memset(nm + ctx->fd_cap, 0, (size_t)(ncap - ctx->fd_cap) * sizeof(uint32_t));
    ctx->fd_masks = nm;
    ctx->fd_cap = ncap;
    return true;
}

static void epoll_sync_fd(sg_shard_ring_t *s, sg_epoll_ctx_t *ctx, int32_t fd) {
    if (fd < 0 || !epoll_ensure_fd_cap(ctx, fd)) {
        return;
    }
    uint32_t new_mask = 0u;
    for (uint32_t i = 0; i < s->op_cap; i++) {
        const sg_pending_op_t *op = &s->ops[i];
        if (op->active && op->in_kernel && op->fd == fd) {
            new_mask |= poll_to_epoll(op->poll_mask);
        }
    }
    uint32_t old_mask = ctx->fd_masks[fd];
    if (new_mask == old_mask) {
        return;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = new_mask;
    ev.data.fd = fd;

    if (old_mask == 0u && new_mask != 0u) {
        if (epoll_ctl(ctx->epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
            ctx->fd_masks[fd] = new_mask;
        } else if (errno == EEXIST && epoll_ctl(ctx->epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
            ctx->fd_masks[fd] = new_mask;
        }
    } else if (old_mask != 0u && new_mask == 0u) {
        (void)epoll_ctl(ctx->epfd, EPOLL_CTL_DEL, fd, NULL);
        ctx->fd_masks[fd] = 0u;
    } else {
        if (epoll_ctl(ctx->epfd, EPOLL_CTL_MOD, fd, &ev) == 0) {
            ctx->fd_masks[fd] = new_mask;
        } else if (errno == ENOENT && epoll_ctl(ctx->epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
            ctx->fd_masks[fd] = new_mask;
        }
    }
}

/* ---- Shard-owned async disk I/O worker thread ---- */

static void *epoll_disk_worker(void *arg) {
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)arg;
    for (;;) {
        pthread_mutex_lock(&ctx->disk_mu);
        while (!ctx->disk_stop && ctx->disk_job_head == ctx->disk_job_tail) {
            pthread_cond_wait(&ctx->disk_cv, &ctx->disk_mu);
        }
        if (ctx->disk_stop && ctx->disk_job_head == ctx->disk_job_tail) {
            pthread_mutex_unlock(&ctx->disk_mu);
            break;
        }
        sg_disk_job_t job = ctx->disk_jobs[ctx->disk_job_head & SG_DISK_Q_MASK];
        ctx->disk_job_head++;
        pthread_mutex_unlock(&ctx->disk_mu);

        int32_t res = 0;
        if (job.kind == SG_OP_DISK_READ) {
            ssize_t r;
            do {
                r = pread(job.fd, job.buf, (size_t)job.len, (off_t)job.offset);
            } while (r < 0 && errno == EINTR);
            res = (r < 0) ? -errno : (int32_t)r;
        } else if (job.kind == SG_OP_DISK_WRITE) {
            ssize_t w;
            do {
                w = pwrite(job.fd, job.buf, (size_t)job.len, (off_t)job.offset);
            } while (w < 0 && errno == EINTR);
            res = (w < 0) ? -errno : (int32_t)w;
        } else if (job.kind == SG_OP_FSYNC) {
            int rc;
            do {
                rc = job.datasync ? fdatasync(job.fd) : fsync(job.fd);
            } while (rc < 0 && errno == EINTR);
            res = (rc < 0) ? -errno : 0;
        }

        pthread_mutex_lock(&ctx->disk_mu);
        while ((ctx->disk_done_tail - ctx->disk_done_head) >= SG_DISK_Q_CAP && !ctx->disk_stop) {
            pthread_mutex_unlock(&ctx->disk_mu);
            sched_yield();
            pthread_mutex_lock(&ctx->disk_mu);
        }
        sg_disk_done_t *d = &ctx->disk_done[ctx->disk_done_tail & SG_DISK_Q_MASK];
        d->op_idx = job.op_idx;
        d->target_ring = job.target_ring;
        d->user_data = job.user_data;
        d->res = res;
        ctx->disk_done_tail++;
        pthread_mutex_unlock(&ctx->disk_mu);

        uint64_t one = 1ULL;
        ssize_t wr = write(ctx->disk_efd, &one, sizeof(one));
        (void)wr;
    }
    return NULL;
}

static bool epoll_ensure_disk_worker(sg_epoll_ctx_t *ctx) {
    if (ctx->disk_started) {
        return true;
    }
    if (pthread_create(&ctx->disk_thread, NULL, epoll_disk_worker, ctx) != 0) {
        return false;
    }
    ctx->disk_started = true;
    return true;
}

static void epoll_drain_disk_done(sg_shard_ring_t *s, sg_epoll_ctx_t *ctx) {
    if (!ctx->disk_started) {
        return;
    }
    uint64_t cnt = 0;
    while (read(ctx->disk_efd, &cnt, sizeof(cnt)) > 0) {
        /* drain eventfd counter */
    }
    for (;;) {
        pthread_mutex_lock(&ctx->disk_mu);
        if (ctx->disk_done_head == ctx->disk_done_tail) {
            pthread_mutex_unlock(&ctx->disk_mu);
            break;
        }
        sg_disk_done_t d = ctx->disk_done[ctx->disk_done_head & SG_DISK_Q_MASK];
        ctx->disk_done_head++;
        pthread_mutex_unlock(&ctx->disk_mu);

        if (d.op_idx < s->op_cap && s->ops[d.op_idx].active) {
            if (!s->ops[d.op_idx].zombie) {
                sg_cqe_push(s, d.target_ring, d.user_data, d.res, 0u, 0u);
            }
            sg_op_free(s, d.op_idx);
        }
    }
}

/* ---- Backend lifecycle & submission ---- */

int32_t sg_epoll_init(sg_shard_ring_t *s, uint32_t sq_entries) {
    int32_t rc = sg_soft_init(s, sq_entries);
    if (rc < 0) {
        return rc;
    }
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)calloc(1, sizeof(sg_epoll_ctx_t));
    if (ctx == NULL) {
        return -ENOMEM;
    }
    ctx->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (ctx->epfd < 0) {
        int err = errno;
        free(ctx);
        return -err;
    }
    ctx->disk_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (ctx->disk_efd < 0) {
        int err = errno;
        close(ctx->epfd);
        free(ctx);
        return -err;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = ctx->disk_efd;
    if (epoll_ctl(ctx->epfd, EPOLL_CTL_ADD, ctx->disk_efd, &ev) < 0) {
        int err = errno;
        close(ctx->disk_efd);
        close(ctx->epfd);
        free(ctx);
        return -err;
    }
    pthread_mutex_init(&ctx->disk_mu, NULL);
    pthread_cond_init(&ctx->disk_cv, NULL);

    ctx->staged_cap = s->op_cap;
    ctx->staged = (uint32_t *)malloc(ctx->staged_cap * sizeof(uint32_t));
    if (ctx->staged == NULL) {
        pthread_cond_destroy(&ctx->disk_cv);
        pthread_mutex_destroy(&ctx->disk_mu);
        close(ctx->disk_efd);
        close(ctx->epfd);
        free(ctx);
        return -ENOMEM;
    }

    s->backend_ctx = ctx;
    return 0;
}

void sg_epoll_destroy(sg_shard_ring_t *s) {
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)s->backend_ctx;
    if (ctx != NULL) {
        if (ctx->disk_started) {
            pthread_mutex_lock(&ctx->disk_mu);
            ctx->disk_stop = true;
            pthread_cond_broadcast(&ctx->disk_cv);
            pthread_mutex_unlock(&ctx->disk_mu);
            pthread_join(ctx->disk_thread, NULL);
        }
        pthread_cond_destroy(&ctx->disk_cv);
        pthread_mutex_destroy(&ctx->disk_mu);
        if (ctx->disk_efd >= 0) close(ctx->disk_efd);
        if (ctx->epfd >= 0) close(ctx->epfd);
        free(ctx->fd_masks);
        free(ctx->staged);
        free(ctx);
        s->backend_ctx = NULL;
    }
    sg_soft_destroy(s);
}

int32_t sg_epoll_enqueue_op(sg_shard_ring_t *s, uint32_t op_idx) {
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)s->backend_ctx;
    sg_pending_op_t *op = &s->ops[op_idx];

    if (op->kind == SG_OP_DISK_READ || op->kind == SG_OP_DISK_WRITE || op->kind == SG_OP_FSYNC) {
        if (!epoll_ensure_disk_worker(ctx)) {
            sg_op_free(s, op_idx);
            return -EAGAIN;
        }
        pthread_mutex_lock(&ctx->disk_mu);
        if ((ctx->disk_job_tail - ctx->disk_job_head) >= SG_DISK_Q_CAP) {
            pthread_mutex_unlock(&ctx->disk_mu);
            sg_op_free(s, op_idx);
            return -EAGAIN;
        }
        sg_disk_job_t *j = &ctx->disk_jobs[ctx->disk_job_tail & SG_DISK_Q_MASK];
        j->op_idx = op_idx;
        j->target_ring = op->target_ring;
        j->kind = op->kind;
        j->datasync = op->datasync;
        j->fd = op->fd;
        j->buf = (op->kind == SG_OP_FSYNC)
                     ? NULL
                     : (s->dma_arena + (size_t)op->dma_id * (size_t)s->dma_size);
        j->offset = op->file_off;
        j->len = op->len;
        j->user_data = op->user_data;
        ctx->disk_job_tail++;
        op->in_kernel = 1u;
        pthread_cond_signal(&ctx->disk_cv);
        pthread_mutex_unlock(&ctx->disk_mu);
        return 0;
    }

    if (ctx->staged_len >= ctx->staged_cap) {
        sg_op_free(s, op_idx);
        return -EAGAIN;
    }
    ctx->staged[ctx->staged_len++] = op_idx;
    return 0;
}

static void epoll_flush_staged(sg_shard_ring_t *s, sg_epoll_ctx_t *ctx) {
    uint32_t n = ctx->staged_len;
    ctx->staged_len = 0u;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t idx = ctx->staged[i];
        if (idx >= s->op_cap || !s->ops[idx].active || s->ops[idx].zombie) {
            continue;
        }
        sg_pending_op_t *op = &s->ops[idx];
        bool rearm = false;
        (void)sg_exec_net_op(s, op, 0u, false, &rearm);
        if (rearm) {
            op->in_kernel = 1u;
            epoll_sync_fd(s, ctx, op->fd);
        } else {
            sg_op_free(s, idx);
        }
    }
}

static int32_t epoll_poll_once(sg_shard_ring_t *s, sg_epoll_ctx_t *ctx, int timeout_ms) {
    struct epoll_event evs[SG_EPOLL_MAX_EVENTS];
    int n;
    do {
        n = epoll_wait(ctx->epfd, evs, SG_EPOLL_MAX_EVENTS, timeout_ms);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return -errno;
    }
    for (int i = 0; i < n; i++) {
        int32_t fd = evs[i].data.fd;
        if (fd == ctx->disk_efd) {
            epoll_drain_disk_done(s, ctx);
            continue;
        }
        uint32_t revents = epoll_to_poll(evs[i].events);
        bool need_resync = false;
        for (uint32_t k = 0; k < s->op_cap; k++) {
            sg_pending_op_t *op = &s->ops[k];
            if (!op->active || !op->in_kernel || op->zombie || op->fd != fd) {
                continue;
            }
            if ((op->poll_mask & revents) == 0u &&
                (revents & (POLLERR | POLLHUP | POLLNVAL)) == 0u) {
                continue;
            }
            bool rearm = false;
            (void)sg_exec_net_op(s, op, revents, true, &rearm);
            if (!rearm) {
                op->in_kernel = 0u;
                sg_op_free(s, k);
                need_resync = true;
            }
        }
        if (need_resync) {
            epoll_sync_fd(s, ctx, fd);
        }
    }
    return n;
}

int32_t sg_epoll_cancel(sg_shard_ring_t *s, uint32_t target_ring, uint64_t target_ud, uint64_t cancel_ud) {
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)s->backend_ctx;
    int32_t idx = sg_op_find_ud(s, target_ud);
    if (idx >= 0) {
        sg_pending_op_t *op = &s->ops[idx];
        uint32_t op_ring = op->target_ring;
        int32_t fd = op->fd;
        if (op->kind == SG_OP_DISK_READ || op->kind == SG_OP_DISK_WRITE || op->kind == SG_OP_FSYNC) {
            op->zombie = 1u;
        } else {
            bool was_armed = (op->in_kernel != 0u);
            op->in_kernel = 0u;
            sg_op_free(s, (uint32_t)idx);
            if (was_armed) {
                epoll_sync_fd(s, ctx, fd);
            }
        }
        sg_cqe_push(s, op_ring, target_ud, -ECANCELED, 0u, 0u);
    }
    sg_cqe_push(s, sg_normalize_target_ring(s, target_ring), cancel_ud, 0, 0u, 0u);
    return 0;
}

int32_t sg_epoll_close_fd(sg_shard_ring_t *s, uint32_t target_ring, int32_t fd, bool is_fixed, uint64_t ud) {
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)s->backend_ctx;
    int32_t real_fd = sg_resolve_fd(s, fd, is_fixed);
    if (real_fd < 0) {
        return real_fd;
    }
    /* Disarm any ops referencing this fd before closing */
    for (uint32_t i = 0; i < s->op_cap; i++) {
        sg_pending_op_t *op = &s->ops[i];
        if (op->active && op->fd == real_fd &&
            op->kind != SG_OP_DISK_READ && op->kind != SG_OP_DISK_WRITE && op->kind != SG_OP_FSYNC) {
            op->in_kernel = 0u;
            sg_op_free(s, i);
        }
    }
    if ((uint32_t)real_fd < ctx->fd_cap && ctx->fd_masks[real_fd] != 0u) {
        (void)epoll_ctl(ctx->epfd, EPOLL_CTL_DEL, real_fd, NULL);
        ctx->fd_masks[real_fd] = 0u;
    }
    int rc = close(real_fd);
    sg_cqe_push(s, sg_normalize_target_ring(s, target_ring), ud, (rc < 0) ? -errno : 0, 0u, 0u);
    return 0;
}

int32_t sg_epoll_arm_latency_poll(sg_shard_ring_t *s, uint64_t ud) {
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

bool sg_epoll_has_cqes(sg_shard_ring_t *s, uint32_t target_ring) {
    uint32_t tr = sg_normalize_target_ring(s, target_ring);
    return sg_cqe_count(s, tr) > 0u;
}

int32_t sg_epoll_submit(sg_shard_ring_t *s, uint32_t target_ring) {
    (void)target_ring;
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)s->backend_ctx;
    uint32_t staged = ctx->staged_len;
    epoll_flush_staged(s, ctx);
    epoll_drain_disk_done(s, ctx);
    (void)epoll_poll_once(s, ctx, 0);
    return (int32_t)staged;
}

int32_t sg_epoll_reap(sg_shard_ring_t *s, uint32_t target_ring,
                      sg_sl_u64 out_ud, sg_sl_i32 out_res,
                      sg_sl_u32 out_flags, sg_sl_u16 out_bid) {
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)s->backend_ctx;
    uint32_t tr = sg_normalize_target_ring(s, target_ring);
    epoll_flush_staged(s, ctx);
    epoll_drain_disk_done(s, ctx);
    if (sg_cqe_count(s, tr) == 0u) {
        (void)epoll_poll_once(s, ctx, 0);
    }
    return sg_cqe_pop_batch(s, tr, out_ud, out_res, out_flags, out_bid);
}

int32_t sg_epoll_submit_and_wait(sg_shard_ring_t *s, uint32_t target_ring,
                                 uint32_t min_complete, uint64_t timeout_ns,
                                 sg_sl_u64 out_ud, sg_sl_i32 out_res,
                                 sg_sl_u32 out_flags, sg_sl_u16 out_bid) {
    sg_epoll_ctx_t *ctx = (sg_epoll_ctx_t *)s->backend_ctx;
    uint32_t tr = sg_normalize_target_ring(s, target_ring);

    epoll_flush_staged(s, ctx);
    epoll_drain_disk_done(s, ctx);

    uint64_t deadline = (timeout_ns > 0u) ? (mono_ns() + timeout_ns) : 0u;
    while (min_complete > 0u && sg_cqe_count(s, tr) < min_complete) {
        int wait_ms = -1;
        if (timeout_ns > 0u) {
            uint64_t now = mono_ns();
            if (now >= deadline) {
                break;
            }
            uint64_t rem_ns = deadline - now;
            uint64_t rem_ms = (rem_ns + 999999ULL) / 1000000ULL;
            if (rem_ms > (uint64_t)INT_MAX) rem_ms = (uint64_t)INT_MAX;
            wait_ms = (int)rem_ms;
        }
        int32_t pr = epoll_poll_once(s, ctx, wait_ms);
        if (pr < 0) {
            return pr;
        }
        epoll_flush_staged(s, ctx);
        epoll_drain_disk_done(s, ctx);
        if (timeout_ns > 0u && mono_ns() >= deadline) {
            break;
        }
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
