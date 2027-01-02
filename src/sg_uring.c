#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_ring_internal.h"

_Static_assert(sizeof(_Atomic uint32_t) == sizeof(uint32_t), "_Atomic uint32_t size mismatch");
_Static_assert(sizeof(_Atomic uint16_t) == sizeof(uint16_t), "_Atomic uint16_t size mismatch");
_Static_assert(SG_CQE_F_BUFFER == IORING_CQE_F_BUFFER, "CQE_F_BUFFER mismatch");
_Static_assert(SG_CQE_F_MORE == IORING_CQE_F_MORE, "CQE_F_MORE mismatch");
_Static_assert(SG_CQE_F_NOTIF == IORING_CQE_F_NOTIF, "CQE_F_NOTIF mismatch");

/* ---- Direct Linux io_uring syscall wrappers (zero liburing dependency) ---- */

static inline int sys_io_uring_setup(uint32_t entries, struct io_uring_params *p) {
    long r = syscall(__NR_io_uring_setup, entries, p);
    return (r < 0) ? -errno : (int)r;
}

static inline int sys_io_uring_enter(int fd, uint32_t to_submit, uint32_t min_complete,
                                     uint32_t flags, const void *arg, size_t argsz) {
    long r = syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, arg, argsz);
    return (r < 0) ? -errno : (int)r;
}

static inline int sys_io_uring_register(int fd, unsigned int opcode, const void *arg,
                                        unsigned int nr_args) {
    long r = syscall(__NR_io_uring_register, fd, opcode, arg, nr_args);
    return (r < 0) ? -errno : (int)r;
}

static inline uint32_t next_pow2_u32(uint32_t v) {
    return sg_next_pow2_u32(v);
}

static inline size_t page_align_up(size_t n) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page = (ps > 0) ? (size_t)ps : 4096u;
    return (n + page - 1u) & ~(page - 1u);
}

static inline uint32_t poll_events_to_uring(uint32_t mask) {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    return __builtin_bswap32(mask);
#else
    return mask;
#endif
}

static inline sg_shard_ring_t *as_shard(uint64_t ring) {
    return sg_as_shard(ring);
}

static inline sg_raw_ring_t *select_ring(sg_shard_ring_t *s, uint32_t target_ring) {
    if (s == NULL) {
        return NULL;
    }
    if (target_ring == SG_RING_MAIN) {
        return s->main_ring.active ? &s->main_ring : NULL;
    }
    if (target_ring == SG_RING_LATENCY) {
        return s->latency_ring.active ? &s->latency_ring : NULL;
    }
    if (target_ring == SG_RING_POLL) {
        return s->poll_ring.active ? &s->poll_ring : NULL;
    }
    return NULL;
}

static inline int32_t soft_enqueue_op(sg_shard_ring_t *s, uint32_t op_idx) {
    if (s->backend == SG_BACKEND_EPOLL) {
        return sg_epoll_enqueue_op(s, op_idx);
    }
    if (s->backend == SG_BACKEND_LINUX_AIO) {
        return sg_aio_enqueue_op(s, op_idx);
    }
    sg_op_free(s, op_idx);
    return -EINVAL;
}

/* ---- Raw io_uring setup / teardown / submission helpers ---- */

static int raw_ring_init(sg_raw_ring_t *r, uint32_t sq_entries,
                         uint32_t preferred_flags, uint32_t fallback_flags) {
    memset(r, 0, sizeof(*r));
    r->fd = -1;

    uint32_t entries = (sq_entries == 0u) ? 256u : sq_entries;
    if (entries < 4u) {
        entries = 4u;
    }
    entries = next_pow2_u32(entries);

    struct io_uring_params params;
    memset(&params, 0, sizeof(params));
    params.flags = preferred_flags;

    int fd = sys_io_uring_setup(entries, &params);
    if (fd == -EINVAL && preferred_flags != fallback_flags) {
        memset(&params, 0, sizeof(params));
        params.flags = fallback_flags;
        fd = sys_io_uring_setup(entries, &params);
    }
    if (fd < 0) {
        return fd;
    }

    r->fd = fd;
    r->features = params.features;
    r->setup_flags = params.flags;

    size_t sq_sz = (size_t)params.sq_off.array + (size_t)params.sq_entries * sizeof(uint32_t);
    size_t cq_sz = (size_t)params.cq_off.cqes + (size_t)params.cq_entries * sizeof(struct io_uring_cqe);
    if ((params.features & IORING_FEAT_SINGLE_MMAP) != 0u) {
        if (cq_sz > sq_sz) {
            sq_sz = cq_sz;
        }
        cq_sz = sq_sz;
    }

    void *sq_ptr = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE, fd, (off_t)IORING_OFF_SQ_RING);
    if (sq_ptr == MAP_FAILED) {
        int err = -errno;
        (void)close(fd);
        r->fd = -1;
        return err;
    }
    r->sq_ptr = sq_ptr;
    r->sq_mmap_len = sq_sz;

    if ((params.features & IORING_FEAT_SINGLE_MMAP) != 0u) {
        r->cq_ptr = sq_ptr;
        r->cq_mmap_len = sq_sz;
        r->single_mmap = true;
    } else {
        void *cq_ptr = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_POPULATE, fd, (off_t)IORING_OFF_CQ_RING);
        if (cq_ptr == MAP_FAILED) {
            int err = -errno;
            (void)munmap(r->sq_ptr, r->sq_mmap_len);
            (void)close(fd);
            memset(r, 0, sizeof(*r));
            r->fd = -1;
            return err;
        }
        r->cq_ptr = cq_ptr;
        r->cq_mmap_len = cq_sz;
        r->single_mmap = false;
    }

    size_t sqes_sz = (size_t)params.sq_entries * sizeof(struct io_uring_sqe);
    void *sqes = mmap(NULL, sqes_sz, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE, fd, (off_t)IORING_OFF_SQES);
    if (sqes == MAP_FAILED) {
        int err = -errno;
        if (!r->single_mmap && r->cq_ptr != NULL) {
            (void)munmap(r->cq_ptr, r->cq_mmap_len);
        }
        (void)munmap(r->sq_ptr, r->sq_mmap_len);
        (void)close(fd);
        memset(r, 0, sizeof(*r));
        r->fd = -1;
        return err;
    }
    r->sqes = (struct io_uring_sqe *)sqes;
    r->sqes_mmap_len = sqes_sz;

    uint8_t *sq_base = (uint8_t *)r->sq_ptr;
    uint8_t *cq_base = (uint8_t *)r->cq_ptr;

    r->sq_head    = (_Atomic uint32_t *)(sq_base + params.sq_off.head);
    r->sq_tail    = (_Atomic uint32_t *)(sq_base + params.sq_off.tail);
    r->sq_flags   = (_Atomic uint32_t *)(sq_base + params.sq_off.flags);
    r->sq_dropped = (uint32_t *)(sq_base + params.sq_off.dropped);
    r->sq_array   = (uint32_t *)(sq_base + params.sq_off.array);
    r->sq_mask    = *(const uint32_t *)(sq_base + params.sq_off.ring_mask);
    r->sq_entries = *(const uint32_t *)(sq_base + params.sq_off.ring_entries);
    r->sq_local_tail = atomic_load_explicit(r->sq_tail, memory_order_relaxed);

    for (uint32_t i = 0; i < r->sq_entries; i++) {
        r->sq_array[i] = i;
    }

    r->cq_head     = (_Atomic uint32_t *)(cq_base + params.cq_off.head);
    r->cq_tail     = (_Atomic uint32_t *)(cq_base + params.cq_off.tail);
    r->cq_overflow = (uint32_t *)(cq_base + params.cq_off.overflow);
    r->cqes        = (struct io_uring_cqe *)(cq_base + params.cq_off.cqes);
    r->cq_mask     = *(const uint32_t *)(cq_base + params.cq_off.ring_mask);
    r->cq_entries  = *(const uint32_t *)(cq_base + params.cq_off.ring_entries);

    r->active = true;
    return 0;
}

static int raw_ring_setup_pbuf(sg_raw_ring_t *r, uint8_t *arena_base, uint32_t buf_size,
                               uint32_t start_bid, uint32_t count) {
    if (count == 0u) {
        return 0;
    }
    uint32_t entries = next_pow2_u32(count);
    if (entries > SG_PBUF_MAX_ENTRIES) {
        return -EINVAL;
    }

    size_t map_len = page_align_up((size_t)entries * sizeof(struct io_uring_buf));
    void *mem = mmap(NULL, map_len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        return -errno;
    }

    struct io_uring_buf_reg reg;
    memset(&reg, 0, sizeof(reg));
    reg.ring_addr = (uint64_t)(uintptr_t)mem;
    reg.ring_entries = entries;
    reg.bgid = 0;
    reg.flags = 0;

    int ret = sys_io_uring_register(r->fd, IORING_REGISTER_PBUF_RING, &reg, 1u);
    if (ret < 0) {
        (void)munmap(mem, map_len);
        return ret;
    }

    r->pbuf_ring = (struct io_uring_buf_ring *)mem;
    r->pbuf_mmap_len = map_len;
    r->pbuf_entries = entries;
    r->pbuf_mask = entries - 1u;
    r->pbuf_tail = 0;
    r->pbuf_registered = true;

    /* Populate initial buffers; never touch buf->resv because buf[0].resv aliases tail. */
    for (uint32_t i = 0; i < count; i++) {
        uint16_t bid = (uint16_t)(start_bid + i);
        struct io_uring_buf *b = &r->pbuf_ring->bufs[r->pbuf_tail & r->pbuf_mask];
        b->addr = (uint64_t)(uintptr_t)(arena_base + (size_t)bid * (size_t)buf_size);
        b->len = buf_size;
        b->bid = bid;
        r->pbuf_tail++;
    }
    atomic_store_explicit((_Atomic uint16_t *)&r->pbuf_ring->tail,
                          r->pbuf_tail, memory_order_release);
    return 0;
}

static int raw_ring_register_files_empty(sg_raw_ring_t *r, const int32_t *neg_fds, uint32_t cap) {
    if (cap == 0u) {
        return 0;
    }
    int ret = sys_io_uring_register(r->fd, IORING_REGISTER_FILES, neg_fds, cap);
    if (ret < 0) {
        return ret;
    }
    r->files_registered = true;
    return 0;
}

static void raw_ring_destroy(sg_raw_ring_t *r) {
    if (!r->active && r->fd < 0) {
        return;
    }
    if (r->pbuf_registered && r->fd >= 0) {
        struct io_uring_buf_reg reg;
        memset(&reg, 0, sizeof(reg));
        reg.bgid = 0;
        (void)sys_io_uring_register(r->fd, IORING_UNREGISTER_PBUF_RING, &reg, 1u);
        r->pbuf_registered = false;
    }
    if (r->pbuf_ring != NULL) {
        (void)munmap(r->pbuf_ring, r->pbuf_mmap_len);
        r->pbuf_ring = NULL;
    }
    if (r->files_registered && r->fd >= 0) {
        (void)sys_io_uring_register(r->fd, IORING_UNREGISTER_FILES, NULL, 0u);
        r->files_registered = false;
    }
    if (r->sqes != NULL) {
        (void)munmap(r->sqes, r->sqes_mmap_len);
        r->sqes = NULL;
    }
    if (!r->single_mmap && r->cq_ptr != NULL) {
        (void)munmap(r->cq_ptr, r->cq_mmap_len);
    }
    r->cq_ptr = NULL;
    if (r->sq_ptr != NULL) {
        (void)munmap(r->sq_ptr, r->sq_mmap_len);
        r->sq_ptr = NULL;
    }
    if (r->fd >= 0) {
        (void)close(r->fd);
        r->fd = -1;
    }
    r->active = false;
}

static int32_t raw_ring_submit(sg_raw_ring_t *r) {
    atomic_store_explicit(r->sq_tail, r->sq_local_tail, memory_order_release);
    uint32_t khead = atomic_load_explicit(r->sq_head, memory_order_acquire);
    uint32_t to_submit = r->sq_local_tail - khead;
    uint32_t sq_flags = atomic_load_explicit(r->sq_flags, memory_order_acquire);

    uint32_t enter_flags = 0u;
    if ((sq_flags & (IORING_SQ_TASKRUN | IORING_SQ_CQ_OVERFLOW)) != 0u) {
        enter_flags |= IORING_ENTER_GETEVENTS;
    }
    if ((r->setup_flags & IORING_SETUP_IOPOLL) != 0u) {
        enter_flags |= IORING_ENTER_GETEVENTS;
    }
    if (to_submit == 0u && enter_flags == 0u) {
        return 0;
    }

    int ret;
    do {
        ret = sys_io_uring_enter(r->fd, to_submit, 0u, enter_flags, NULL, 0u);
    } while (ret == -EINTR);
    return (int32_t)ret;
}

static int32_t raw_ring_ensure_sqes(sg_raw_ring_t *r, uint32_t need) {
    if (need > r->sq_entries) {
        return -EAGAIN;
    }
    uint32_t head = atomic_load_explicit(r->sq_head, memory_order_acquire);
    if (r->sq_entries - (r->sq_local_tail - head) >= need) {
        return 0;
    }

    int32_t sret = raw_ring_submit(r);
    if (sret < 0) {
        return sret;
    }

    head = atomic_load_explicit(r->sq_head, memory_order_acquire);
    if (r->sq_entries - (r->sq_local_tail - head) >= need) {
        return 0;
    }
    return -EAGAIN;
}

static inline struct io_uring_sqe *raw_ring_alloc_sqe_unchecked(sg_raw_ring_t *r) {
    uint32_t idx = r->sq_local_tail & r->sq_mask;
    r->sq_array[idx] = idx;
    struct io_uring_sqe *sqe = &r->sqes[idx];
    memset(sqe, 0, sizeof(*sqe));
    r->sq_local_tail++;
    return sqe;
}

static struct io_uring_sqe *raw_ring_get_sqe(sg_raw_ring_t *r, int32_t *out_err) {
    int32_t rc = raw_ring_ensure_sqes(r, 1u);
    if (rc < 0) {
        *out_err = rc;
        return NULL;
    }
    *out_err = 0;
    return raw_ring_alloc_sqe_unchecked(r);
}

/* ---- TX / RX / DMA buffer lookup helpers ---- */

static inline bool resolve_tx_buf(sg_shard_ring_t *s, uint16_t tx_id,
                                  uint8_t **out_ptr, uint32_t *out_cap,
                                  sg_tx_desc_t **out_desc) {
    if (s == NULL) {
        return false;
    }
    if ((tx_id & SG_TX_LARGE_BIT) != 0u) {
        uint32_t idx = (uint32_t)(tx_id & ~SG_TX_LARGE_BIT);
        if (idx >= s->tx_large_count) {
            return false;
        }
        if (out_ptr != NULL) {
            *out_ptr = s->tx_large_arena + (size_t)idx * (size_t)s->tx_large_size;
        }
        if (out_cap != NULL) {
            *out_cap = s->tx_large_size;
        }
        if (out_desc != NULL) {
            *out_desc = &s->tx_large_descs[idx];
        }
        return true;
    }
    uint32_t idx = (uint32_t)tx_id;
    if (idx >= s->tx_small_count) {
        return false;
    }
    if (out_ptr != NULL) {
        *out_ptr = s->tx_small_arena + (size_t)idx * (size_t)s->tx_small_size;
    }
    if (out_cap != NULL) {
        *out_cap = s->tx_small_size;
    }
    if (out_desc != NULL) {
        *out_desc = &s->tx_small_descs[idx];
    }
    return true;
}

static int32_t fill_sockaddr(uint8_t family, sg_csl_u8 ip, uint16_t port,
                             struct sockaddr_storage *ss, socklen_t *out_len) {
    memset(ss, 0, sizeof(*ss));
    if (family == SG_AF_V4) {
        if (ip.data == NULL || ip.len < 4) {
            return -EINVAL;
        }
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        memcpy(&sin->sin_addr, ip.data, 4u);
        *out_len = (socklen_t)sizeof(*sin);
        return 0;
    }
    if (family == SG_AF_V6) {
        if (ip.data == NULL || ip.len < 16) {
            return -EINVAL;
        }
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        memcpy(&sin6->sin6_addr, ip.data, 16u);
        *out_len = (socklen_t)sizeof(*sin6);
        return 0;
    }
    return -EAFNOSUPPORT;
}

/* ---- Ring lifecycle ---- */

uint32_t sg_align_offset_4k(sg_sl_u8 buf) {
    if (buf.data == NULL) {
        return 0u;
    }
    uintptr_t p = (uintptr_t)buf.data;
    uintptr_t rem = p & (uintptr_t)(SG_DMA_ALIGN - 1u);
    return (rem == 0u) ? 0u : (uint32_t)(SG_DMA_ALIGN - rem);
}

static uint32_t resolve_env_backend(uint32_t requested) {
    if (requested != SG_BACKEND_AUTO) {
        return requested;
    }
    const char *env = getenv("SEAGULL_BACKEND");
    if (env == NULL || env[0] == '\0' || strcmp(env, "auto") == 0) {
        return SG_BACKEND_AUTO;
    }
    if (strcmp(env, "io_uring") == 0 || strcmp(env, "uring") == 0) {
        return SG_BACKEND_IO_URING;
    }
    if (strcmp(env, "linux-aio") == 0 || strcmp(env, "linux_aio") == 0 || strcmp(env, "aio") == 0) {
        return SG_BACKEND_LINUX_AIO;
    }
    if (strcmp(env, "epoll") == 0) {
        return SG_BACKEND_EPOLL;
    }
    return SG_BACKEND_AUTO;
}

static uint64_t ring_create_single_backend(uint32_t chosen_backend,
                                           uint32_t sq_entries,
                                           sg_sl_u8 rx_backing, uint32_t rx_count, uint32_t rx_size,
                                           sg_sl_u8 tx_small_backing, uint32_t tx_small_count, uint32_t tx_small_size,
                                           sg_sl_u8 tx_large_backing, uint32_t tx_large_count, uint32_t tx_large_size,
                                           sg_sl_u8 dma_backing, uint32_t dma_count, uint32_t dma_size,
                                           uint32_t fixed_files_cap,
                                           bool enable_latency_ring,
                                           bool enable_poll_ring) {
    if (rx_count > SG_PBUF_MAX_ENTRIES ||
        tx_small_count > 32767u || tx_large_count > 32767u ||
        dma_count > 65535u) {
        return 0;
    }

    sg_shard_ring_t *s = (sg_shard_ring_t *)calloc(1u, sizeof(*s));
    if (s == NULL) {
        return 0;
    }
    s->backend = chosen_backend;
    s->enable_latency_ring = enable_latency_ring;
    s->enable_poll_ring = enable_poll_ring;
    s->main_ring.fd = -1;
    s->latency_ring.fd = -1;
    s->poll_ring.fd = -1;
    s->splice_pipe[0] = -1;
    s->splice_pipe[1] = -1;

    if (chosen_backend == SG_BACKEND_IO_URING) {
        uint32_t main_flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
        if (raw_ring_init(&s->main_ring, sq_entries, main_flags, 0u) < 0) {
            goto fail;
        }
        if (enable_latency_ring) {
            uint32_t lat_flags = IORING_SETUP_SINGLE_ISSUER;
            if (raw_ring_init(&s->latency_ring, sq_entries, lat_flags, 0u) < 0) {
                goto fail;
            }
        }
        if (enable_poll_ring) {
            uint32_t poll_flags = IORING_SETUP_IOPOLL | IORING_SETUP_SINGLE_ISSUER;
            if (raw_ring_init(&s->poll_ring, sq_entries, poll_flags, IORING_SETUP_IOPOLL) < 0) {
                goto fail;
            }
        }
    }

    /* RX arena (+ PBUF_RING on io_uring, or software free-stack on epoll / linux-aio). */
    if (rx_count > 0u) {
        uint32_t rsz = (rx_size == 0u) ? 4096u : rx_size;
        uint32_t main_cnt = rx_count;
        uint32_t lat_cnt = 0u;
        if (enable_latency_ring) {
            lat_cnt = (rx_count <= 1024u) ? rx_count : 1024u;
            if (main_cnt + lat_cnt > 65535u) {
                lat_cnt = 65535u - main_cnt;
            }
        }
        uint32_t total_rx = main_cnt + lat_cnt;
        size_t need_bytes = (size_t)total_rx * (size_t)rsz;
        if (rx_backing.data != NULL && rx_backing.len >= (int64_t)need_bytes) {
            s->rx_arena = rx_backing.data;
            s->rx_arena_len = need_bytes;
            s->rx_external = true;
        } else {
            size_t arena_len = page_align_up(need_bytes);
            void *mem = mmap(NULL, arena_len, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mem == MAP_FAILED) {
                goto fail;
            }
            s->rx_arena = (uint8_t *)mem;
            s->rx_arena_len = arena_len;
            s->rx_external = false;
        }
        s->rx_size = rsz;
        s->main_rx_count = main_cnt;
        s->lat_rx_count = lat_cnt;
        s->rx_total = total_rx;

        if (chosen_backend == SG_BACKEND_IO_URING) {
            if (raw_ring_setup_pbuf(&s->main_ring, s->rx_arena, rsz, 0u, main_cnt) < 0) {
                goto fail;
            }
            if (enable_latency_ring && lat_cnt > 0u) {
                if (raw_ring_setup_pbuf(&s->latency_ring, s->rx_arena, rsz, main_cnt, lat_cnt) < 0) {
                    goto fail;
                }
            }
        }
    }

    /* Small TX slab */
    if (tx_small_count > 0u) {
        uint32_t tsz = (tx_small_size == 0u) ? 4096u : tx_small_size;
        size_t need_bytes = (size_t)tx_small_count * (size_t)tsz;
        if (tx_small_backing.data != NULL && tx_small_backing.len >= (int64_t)need_bytes) {
            s->tx_small_arena = tx_small_backing.data;
            s->tx_small_arena_len = need_bytes;
            s->tx_small_external = true;
        } else {
            size_t arena_len = page_align_up(need_bytes);
            void *mem = mmap(NULL, arena_len, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mem == MAP_FAILED) {
                goto fail;
            }
            s->tx_small_arena = (uint8_t *)mem;
            s->tx_small_arena_len = arena_len;
            s->tx_small_external = false;
        }
        s->tx_small_count = tx_small_count;
        s->tx_small_size = tsz;
        s->tx_small_descs = (sg_tx_desc_t *)calloc(tx_small_count, sizeof(sg_tx_desc_t));
        s->tx_small_free = (uint16_t *)malloc(tx_small_count * sizeof(uint16_t));
        s->tx_small_used = (uint8_t *)calloc(tx_small_count, sizeof(uint8_t));
        if (s->tx_small_descs == NULL || s->tx_small_free == NULL || s->tx_small_used == NULL) {
            goto fail;
        }
        for (uint32_t i = 0; i < tx_small_count; i++) {
            s->tx_small_free[i] = (uint16_t)(tx_small_count - 1u - i);
        }
        s->tx_small_free_top = tx_small_count;
    }

    /* Large TX slab */
    if (tx_large_count > 0u) {
        uint32_t tsz = (tx_large_size == 0u) ? 65536u : tx_large_size;
        size_t need_bytes = (size_t)tx_large_count * (size_t)tsz;
        if (tx_large_backing.data != NULL && tx_large_backing.len >= (int64_t)need_bytes) {
            s->tx_large_arena = tx_large_backing.data;
            s->tx_large_arena_len = need_bytes;
            s->tx_large_external = true;
        } else {
            size_t arena_len = page_align_up(need_bytes);
            void *mem = mmap(NULL, arena_len, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mem == MAP_FAILED) {
                goto fail;
            }
            s->tx_large_arena = (uint8_t *)mem;
            s->tx_large_arena_len = arena_len;
            s->tx_large_external = false;
        }
        s->tx_large_count = tx_large_count;
        s->tx_large_size = tsz;
        s->tx_large_descs = (sg_tx_desc_t *)calloc(tx_large_count, sizeof(sg_tx_desc_t));
        s->tx_large_free = (uint16_t *)malloc(tx_large_count * sizeof(uint16_t));
        s->tx_large_used = (uint8_t *)calloc(tx_large_count, sizeof(uint8_t));
        if (s->tx_large_descs == NULL || s->tx_large_free == NULL || s->tx_large_used == NULL) {
            goto fail;
        }
        for (uint32_t i = 0; i < tx_large_count; i++) {
            s->tx_large_free[i] = (uint16_t)(tx_large_count - 1u - i);
        }
        s->tx_large_free_top = tx_large_count;
    }

    /* 4 KiB page-aligned DMA disk slab */
    if (dma_count > 0u) {
        uint32_t dsz = (dma_size == 0u) ? SG_DMA_ALIGN : dma_size;
        dsz = (dsz + SG_DMA_ALIGN - 1u) & ~(SG_DMA_ALIGN - 1u);
        size_t need_bytes = (size_t)dma_count * (size_t)dsz;
        if (dma_backing.data != NULL &&
            (((uintptr_t)dma_backing.data & (uintptr_t)(SG_DMA_ALIGN - 1u)) == 0u) &&
            dma_backing.len >= (int64_t)need_bytes) {
            s->dma_arena = dma_backing.data;
            s->dma_arena_len = need_bytes;
            s->dma_external = true;
        } else {
            size_t arena_len = page_align_up(need_bytes);
            void *mem = mmap(NULL, arena_len, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (mem == MAP_FAILED) {
                goto fail;
            }
            s->dma_arena = (uint8_t *)mem;
            s->dma_arena_len = arena_len;
            s->dma_external = false;
        }
        s->dma_count = dma_count;
        s->dma_size = dsz;
        s->dma_free = (uint16_t *)malloc(dma_count * sizeof(uint16_t));
        s->dma_used = (uint8_t *)calloc(dma_count, sizeof(uint8_t));
        if (s->dma_free == NULL || s->dma_used == NULL) {
            goto fail;
        }
        for (uint32_t i = 0; i < dma_count; i++) {
            s->dma_free[i] = (uint16_t)(dma_count - 1u - i);
        }
        s->dma_free_top = dma_count;
    }

    /* Sparse fixed file table (kernel-registered on io_uring, software fd map on epoll/linux-aio) */
    if (fixed_files_cap > 0u) {
        if (chosen_backend == SG_BACKEND_IO_URING) {
            int32_t *neg_fds = (int32_t *)malloc(fixed_files_cap * sizeof(int32_t));
            if (neg_fds == NULL) {
                goto fail;
            }
            for (uint32_t i = 0; i < fixed_files_cap; i++) {
                neg_fds[i] = -1;
            }
            int rc = raw_ring_register_files_empty(&s->main_ring, neg_fds, fixed_files_cap);
            if (rc == 0 && s->latency_ring.active) {
                rc = raw_ring_register_files_empty(&s->latency_ring, neg_fds, fixed_files_cap);
            }
            if (rc == 0 && s->poll_ring.active) {
                rc = raw_ring_register_files_empty(&s->poll_ring, neg_fds, fixed_files_cap);
            }
            free(neg_fds);
            if (rc < 0) {
                goto fail;
            }
        }

        s->fixed_files_cap = fixed_files_cap;
        s->file_free_stack = (uint32_t *)malloc(fixed_files_cap * sizeof(uint32_t));
        s->file_slot_used = (uint8_t *)calloc(fixed_files_cap, sizeof(uint8_t));
        s->file_raw_fds = (int32_t *)malloc(fixed_files_cap * sizeof(int32_t));
        if (s->file_free_stack == NULL || s->file_slot_used == NULL || s->file_raw_fds == NULL) {
            goto fail;
        }
        for (uint32_t i = 0; i < fixed_files_cap; i++) {
            s->file_free_stack[i] = fixed_files_cap - 1u - i;
            s->file_raw_fds[i] = -1;
        }
        s->file_free_top = fixed_files_cap;
    }

    /* Reusable pipe pair for zero-copy splice */
    if (pipe2(s->splice_pipe, O_NONBLOCK | O_CLOEXEC) < 0) {
        goto fail;
    }

    /* Shared template msghdr for RECVMSG */
    memset(&s->recvmsg_tmpl, 0, sizeof(s->recvmsg_tmpl));
    s->recvmsg_tmpl.msg_namelen = (socklen_t)sizeof(struct sockaddr_storage);
    s->recvmsg_tmpl.msg_controllen = SG_CMSG_CAP;
    s->recvmsg_tmpl.msg_iov = NULL;
    s->recvmsg_tmpl.msg_iovlen = 0;

    if (chosen_backend == SG_BACKEND_EPOLL) {
        if (sg_epoll_init(s, sq_entries) < 0) {
            goto fail;
        }
    } else if (chosen_backend == SG_BACKEND_LINUX_AIO) {
        if (sg_aio_init(s, sq_entries) < 0) {
            goto fail;
        }
    }

    return (uint64_t)(uintptr_t)s;

fail:
    sg_ring_destroy((uint64_t)(uintptr_t)s);
    return 0;
}

uint64_t sg_ring_create_backend_external(uint32_t backend,
                                         uint32_t sq_entries,
                                         sg_sl_u8 rx_backing, uint32_t rx_count, uint32_t rx_size,
                                         sg_sl_u8 tx_small_backing, uint32_t tx_small_count, uint32_t tx_small_size,
                                         sg_sl_u8 tx_large_backing, uint32_t tx_large_count, uint32_t tx_large_size,
                                         sg_sl_u8 dma_backing, uint32_t dma_count, uint32_t dma_size,
                                         uint32_t fixed_files_cap,
                                         bool enable_latency_ring,
                                         bool enable_poll_ring) {
    uint32_t target = resolve_env_backend(backend);
    if (target != SG_BACKEND_AUTO) {
        return ring_create_single_backend(target, sq_entries,
                                          rx_backing, rx_count, rx_size,
                                          tx_small_backing, tx_small_count, tx_small_size,
                                          tx_large_backing, tx_large_count, tx_large_size,
                                          dma_backing, dma_count, dma_size,
                                          fixed_files_cap,
                                          enable_latency_ring, enable_poll_ring);
    }
    /* Seastar-style auto fallback chain: io_uring -> linux-aio -> epoll */
    static const uint32_t order[3] = {
        SG_BACKEND_IO_URING,
        SG_BACKEND_LINUX_AIO,
        SG_BACKEND_EPOLL,
    };
    for (uint32_t i = 0; i < 3u; i++) {
        uint64_t r = ring_create_single_backend(order[i], sq_entries,
                                                rx_backing, rx_count, rx_size,
                                                tx_small_backing, tx_small_count, tx_small_size,
                                                tx_large_backing, tx_large_count, tx_large_size,
                                                dma_backing, dma_count, dma_size,
                                                fixed_files_cap,
                                                enable_latency_ring, enable_poll_ring);
        if (r != 0u) {
            return r;
        }
    }
    return 0u;
}

uint64_t sg_ring_create_external(uint32_t sq_entries,
                                 sg_sl_u8 rx_backing, uint32_t rx_count, uint32_t rx_size,
                                 sg_sl_u8 tx_small_backing, uint32_t tx_small_count, uint32_t tx_small_size,
                                 sg_sl_u8 tx_large_backing, uint32_t tx_large_count, uint32_t tx_large_size,
                                 sg_sl_u8 dma_backing, uint32_t dma_count, uint32_t dma_size,
                                 uint32_t fixed_files_cap,
                                 bool enable_latency_ring,
                                 bool enable_poll_ring) {
    return sg_ring_create_backend_external(SG_BACKEND_AUTO, sq_entries,
                                           rx_backing, rx_count, rx_size,
                                           tx_small_backing, tx_small_count, tx_small_size,
                                           tx_large_backing, tx_large_count, tx_large_size,
                                           dma_backing, dma_count, dma_size,
                                           fixed_files_cap,
                                           enable_latency_ring, enable_poll_ring);
}

uint64_t sg_ring_create_backend(uint32_t backend,
                                uint32_t sq_entries,
                                uint32_t rx_count, uint32_t rx_size,
                                uint32_t tx_small_count, uint32_t tx_small_size,
                                uint32_t tx_large_count, uint32_t tx_large_size,
                                uint32_t dma_count, uint32_t dma_size,
                                uint32_t fixed_files_cap,
                                bool enable_latency_ring,
                                bool enable_poll_ring) {
    sg_sl_u8 empty = {NULL, 0};
    return sg_ring_create_backend_external(backend, sq_entries,
                                           empty, rx_count, rx_size,
                                           empty, tx_small_count, tx_small_size,
                                           empty, tx_large_count, tx_large_size,
                                           empty, dma_count, dma_size,
                                           fixed_files_cap,
                                           enable_latency_ring, enable_poll_ring);
}

uint64_t sg_ring_create(uint32_t sq_entries,
                        uint32_t rx_count, uint32_t rx_size,
                        uint32_t tx_small_count, uint32_t tx_small_size,
                        uint32_t tx_large_count, uint32_t tx_large_size,
                        uint32_t dma_count, uint32_t dma_size,
                        uint32_t fixed_files_cap,
                        bool enable_latency_ring,
                        bool enable_poll_ring) {
    return sg_ring_create_backend(SG_BACKEND_AUTO, sq_entries, rx_count, rx_size,
                                  tx_small_count, tx_small_size,
                                  tx_large_count, tx_large_size,
                                  dma_count, dma_size, fixed_files_cap,
                                  enable_latency_ring, enable_poll_ring);
}

uint32_t sg_ring_backend(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    return (s != NULL) ? s->backend : SG_BACKEND_AUTO;
}

void sg_ring_destroy(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return;
    }

    if (s->backend == SG_BACKEND_EPOLL) {
        sg_epoll_destroy(s);
    } else if (s->backend == SG_BACKEND_LINUX_AIO) {
        sg_aio_destroy(s);
    }

    raw_ring_destroy(&s->poll_ring);
    raw_ring_destroy(&s->latency_ring);
    raw_ring_destroy(&s->main_ring);

    if (s->splice_pipe[0] >= 0) {
        (void)close(s->splice_pipe[0]);
    }
    if (s->splice_pipe[1] >= 0) {
        (void)close(s->splice_pipe[1]);
    }

    if (s->rx_arena != NULL && !s->rx_external) {
        (void)munmap(s->rx_arena, s->rx_arena_len);
    }
    if (s->tx_small_arena != NULL && !s->tx_small_external) {
        (void)munmap(s->tx_small_arena, s->tx_small_arena_len);
    }
    free(s->tx_small_descs);
    free(s->tx_small_free);
    free(s->tx_small_used);

    if (s->tx_large_arena != NULL && !s->tx_large_external) {
        (void)munmap(s->tx_large_arena, s->tx_large_arena_len);
    }
    free(s->tx_large_descs);
    free(s->tx_large_free);
    free(s->tx_large_used);

    if (s->dma_arena != NULL && !s->dma_external) {
        (void)munmap(s->dma_arena, s->dma_arena_len);
    }
    free(s->dma_free);
    free(s->dma_used);

    free(s->file_free_stack);
    free(s->file_slot_used);
    free(s->file_raw_fds);

    free(s);
}

int32_t sg_ring_register_napi(uint64_t ring, uint32_t busy_poll_to_us, bool prefer_busy_poll) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || !s->main_ring.active) {
        return -EINVAL;
    }

    struct io_uring_napi napi;
    memset(&napi, 0, sizeof(napi));
    napi.busy_poll_to = busy_poll_to_us;
    napi.prefer_busy_poll = prefer_busy_poll ? 1u : 0u;

    int ret = sys_io_uring_register(s->main_ring.fd, IORING_REGISTER_NAPI, &napi, 1u);
    if (ret < 0) {
        return (int32_t)ret;
    }
    if (s->latency_ring.active) {
        int lret = sys_io_uring_register(s->latency_ring.fd, IORING_REGISTER_NAPI, &napi, 1u);
        if (lret < 0) {
            return (int32_t)lret;
        }
    }
    return 0;
}

/* ---- Fixed file table (IORING_REGISTER_FILES) ---- */

static int raw_ring_update_file(sg_raw_ring_t *r, uint32_t slot, int32_t fd) {
    if (!r->active || !r->files_registered) {
        return 0;
    }
    struct io_uring_files_update up;
    memset(&up, 0, sizeof(up));
    up.offset = slot;
    up.fds = (uint64_t)(uintptr_t)&fd;
    int ret = sys_io_uring_register(r->fd, IORING_REGISTER_FILES_UPDATE, &up, 1u);
    return (ret < 0) ? ret : 0;
}

int32_t sg_file_alloc_slot(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || s->fixed_files_cap == 0u) {
        return -EINVAL;
    }
    if (s->file_free_top == 0u) {
        return -ENOMEM;
    }
    uint32_t slot = s->file_free_stack[--s->file_free_top];
    s->file_slot_used[slot] = 1u;
    s->file_raw_fds[slot] = -1;
    return (int32_t)slot;
}

void sg_file_release_slot(uint64_t ring, uint32_t file_slot) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || file_slot >= s->fixed_files_cap || s->file_slot_used[file_slot] == 0u) {
        return;
    }
    s->file_slot_used[file_slot] = 0u;
    s->file_raw_fds[file_slot] = -1;
    s->file_free_stack[s->file_free_top++] = file_slot;
}

int32_t sg_file_register(uint64_t ring, int32_t fd) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0 || s->fixed_files_cap == 0u) {
        return -EINVAL;
    }
    int32_t slot = sg_file_alloc_slot(ring);
    if (slot < 0) {
        return slot;
    }

    int rc = raw_ring_update_file(&s->main_ring, (uint32_t)slot, fd);
    if (rc < 0) {
        sg_file_release_slot(ring, (uint32_t)slot);
        return (int32_t)rc;
    }
    if (s->latency_ring.active) {
        rc = raw_ring_update_file(&s->latency_ring, (uint32_t)slot, fd);
        if (rc < 0) {
            (void)raw_ring_update_file(&s->main_ring, (uint32_t)slot, -1);
            sg_file_release_slot(ring, (uint32_t)slot);
            return (int32_t)rc;
        }
    }
    if (s->poll_ring.active) {
        rc = raw_ring_update_file(&s->poll_ring, (uint32_t)slot, fd);
        if (rc < 0) {
            (void)raw_ring_update_file(&s->latency_ring, (uint32_t)slot, -1);
            (void)raw_ring_update_file(&s->main_ring, (uint32_t)slot, -1);
            sg_file_release_slot(ring, (uint32_t)slot);
            return (int32_t)rc;
        }
    }

    s->file_raw_fds[slot] = fd;
    return slot;
}

int32_t sg_file_unregister(uint64_t ring, uint32_t file_slot) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || file_slot >= s->fixed_files_cap || s->file_slot_used[file_slot] == 0u) {
        return -EINVAL;
    }

    int rc = raw_ring_update_file(&s->main_ring, file_slot, -1);
    int lrc = raw_ring_update_file(&s->latency_ring, file_slot, -1);
    int prc = raw_ring_update_file(&s->poll_ring, file_slot, -1);

    sg_file_release_slot(ring, file_slot);

    if (rc < 0) {
        return (int32_t)rc;
    }
    if (lrc < 0) {
        return (int32_t)lrc;
    }
    return (int32_t)prc;
}

int32_t sg_file_raw_fd(uint64_t ring, uint32_t file_slot) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || file_slot >= s->fixed_files_cap || s->file_slot_used[file_slot] == 0u) {
        return -1;
    }
    return s->file_raw_fds[file_slot];
}

/* ---- RX PBUF_RING accessors ---- */

int32_t sg_rx_read(uint64_t ring, uint16_t rx_id, uint32_t offset, sg_sl_u8 dst) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || rx_id >= s->rx_total || dst.len < 0 || offset > s->rx_size) {
        return -EINVAL;
    }
    if (dst.len == 0) {
        return 0;
    }
    if (dst.data == NULL) {
        return -EINVAL;
    }
    uint32_t avail = s->rx_size - offset;
    uint32_t n = ((uint64_t)dst.len < (uint64_t)avail) ? (uint32_t)dst.len : avail;
    if (n > 0u) {
        const uint8_t *src = s->rx_arena + (size_t)rx_id * (size_t)s->rx_size + offset;
        memcpy(dst.data, src, n);
    }
    return (int32_t)n;
}

void sg_rx_recycle(uint64_t ring, uint16_t rx_id) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || rx_id >= s->rx_total) {
        return;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        sg_rx_push_free(s, rx_id);
        return;
    }

    sg_raw_ring_t *r = NULL;
    if (rx_id < s->main_rx_count) {
        r = &s->main_ring;
    } else if (s->latency_ring.active) {
        r = &s->latency_ring;
    }
    if (r == NULL || !r->pbuf_registered) {
        return;
    }

    struct io_uring_buf *b = &r->pbuf_ring->bufs[r->pbuf_tail & r->pbuf_mask];
    b->addr = (uint64_t)(uintptr_t)(s->rx_arena + (size_t)rx_id * (size_t)s->rx_size);
    b->len = s->rx_size;
    b->bid = rx_id;
    /* Never write b->resv: bufs[0].resv overlaps pbuf_ring->tail. */
    r->pbuf_tail++;
    atomic_store_explicit((_Atomic uint16_t *)&r->pbuf_ring->tail,
                          r->pbuf_tail, memory_order_release);
}

uint32_t sg_rx_buf_size(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    return (s != NULL) ? s->rx_size : 0u;
}

bool sg_rx_parse_dgram(uint64_t ring, uint16_t rx_id, uint32_t raw_len,
                       sg_sl_u8 out_peer_ip, sg_sl_u8 out_local_ip, sg_sl_u32 out_fields) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || rx_id >= s->rx_total || raw_len > s->rx_size) {
        return false;
    }
    if (out_peer_ip.data == NULL || out_peer_ip.len < 16 ||
        out_local_ip.data == NULL || out_local_ip.len < 16 ||
        out_fields.data == NULL || out_fields.len < 7) {
        return false;
    }

    uint32_t name_stride = (uint32_t)s->recvmsg_tmpl.msg_namelen;
    uint32_t ctrl_stride = (uint32_t)s->recvmsg_tmpl.msg_controllen;
    uint32_t header_len = (uint32_t)sizeof(struct io_uring_recvmsg_out) + name_stride + ctrl_stride;
    if (raw_len < header_len || header_len > s->rx_size) {
        return false;
    }

    const uint8_t *base = s->rx_arena + (size_t)rx_id * (size_t)s->rx_size;
    struct io_uring_recvmsg_out hdr;
    memcpy(&hdr, base, sizeof(hdr));

    memset(out_peer_ip.data, 0, 16u);
    memset(out_local_ip.data, 0, 16u);
    memset(out_fields.data, 0, 7u * sizeof(uint32_t));

    uint32_t peer_family = SG_AF_NONE;
    uint32_t peer_port = 0u;
    uint32_t local_family = SG_AF_NONE;
    uint32_t ecn = 0u;
    uint32_t gro_size = 0u;

    /* Peer sockaddr */
    const uint8_t *name_ptr = base + sizeof(struct io_uring_recvmsg_out);
    uint32_t name_len = (hdr.namelen < name_stride) ? hdr.namelen : name_stride;
    if (name_len >= sizeof(sa_family_t)) {
        sa_family_t af = 0;
        memcpy(&af, name_ptr, sizeof(af));
        if (af == AF_INET && name_len >= sizeof(struct sockaddr_in)) {
            struct sockaddr_in sin;
            memcpy(&sin, name_ptr, sizeof(sin));
            memcpy(out_peer_ip.data, &sin.sin_addr, 4u);
            peer_family = SG_AF_V4;
            peer_port = (uint32_t)ntohs(sin.sin_port);
        } else if (af == AF_INET6 && name_len >= sizeof(struct sockaddr_in6)) {
            struct sockaddr_in6 sin6;
            memcpy(&sin6, name_ptr, sizeof(sin6));
            memcpy(out_peer_ip.data, &sin6.sin6_addr, 16u);
            peer_family = SG_AF_V6;
            peer_port = (uint32_t)ntohs(sin6.sin6_port);
        }
    }

    /* Control messages (PKTINFO, ECN/TOS/TCLASS, UDP_GRO) */
    const uint8_t *ctrl_ptr = name_ptr + name_stride;
    uint32_t ctrl_len = (hdr.controllen < ctrl_stride) ? hdr.controllen : ctrl_stride;
    size_t pos = 0u;
    while (pos + sizeof(struct cmsghdr) <= ctrl_len) {
        struct cmsghdr ch;
        memcpy(&ch, ctrl_ptr + pos, sizeof(ch));
        if (ch.cmsg_len < sizeof(struct cmsghdr) || ch.cmsg_len > ctrl_len - pos) {
            break;
        }
        size_t data_off = CMSG_ALIGN(sizeof(struct cmsghdr));
        if (ch.cmsg_len < data_off) {
            break;
        }
        const uint8_t *cdata = ctrl_ptr + pos + data_off;
        size_t dlen = ch.cmsg_len - data_off;

        if (ch.cmsg_level == IPPROTO_IP && ch.cmsg_type == IP_PKTINFO) {
            if (dlen >= sizeof(struct in_pktinfo)) {
                struct in_pktinfo pi;
                memcpy(&pi, cdata, sizeof(pi));
                memset(out_local_ip.data, 0, 16u);
                memcpy(out_local_ip.data, &pi.ipi_addr, 4u);
                local_family = SG_AF_V4;
            }
        } else if (ch.cmsg_level == IPPROTO_IPV6 && ch.cmsg_type == IPV6_PKTINFO) {
            if (dlen >= sizeof(struct in6_pktinfo)) {
                struct in6_pktinfo pi6;
                memcpy(&pi6, cdata, sizeof(pi6));
                memcpy(out_local_ip.data, &pi6.ipi6_addr, 16u);
                local_family = SG_AF_V6;
            }
        } else if (ch.cmsg_level == IPPROTO_IP && ch.cmsg_type == IP_TOS) {
            if (dlen >= sizeof(int)) {
                int tos = 0;
                memcpy(&tos, cdata, sizeof(tos));
                ecn = (uint32_t)tos & 0x03u;
            } else if (dlen >= 1u) {
                ecn = (uint32_t)cdata[0] & 0x03u;
            }
        } else if (ch.cmsg_level == IPPROTO_IPV6 && ch.cmsg_type == IPV6_TCLASS) {
            if (dlen >= sizeof(int)) {
                int tclass = 0;
                memcpy(&tclass, cdata, sizeof(tclass));
                ecn = (uint32_t)tclass & 0x03u;
            } else if (dlen >= 1u) {
                ecn = (uint32_t)cdata[0] & 0x03u;
            }
        } else if (ch.cmsg_level == SOL_UDP && ch.cmsg_type == UDP_GRO) {
            if (dlen >= sizeof(uint16_t)) {
                uint16_t gs = 0;
                memcpy(&gs, cdata, sizeof(gs));
                gro_size = (uint32_t)gs;
            }
        }

        size_t step = CMSG_ALIGN(ch.cmsg_len);
        if (step == 0u || step > ctrl_len - pos) {
            break;
        }
        pos += step;
    }

    uint32_t avail_payload = raw_len - header_len;
    uint32_t payload_len = (hdr.payloadlen <= avail_payload) ? hdr.payloadlen : avail_payload;

    out_fields.data[0] = peer_family;
    out_fields.data[1] = peer_port;
    out_fields.data[2] = local_family;
    out_fields.data[3] = ecn;
    out_fields.data[4] = gro_size;
    out_fields.data[5] = header_len;
    out_fields.data[6] = payload_len;
    return true;
}

/* ---- Two-tier TX slab + scatter-gather + UDP msghdr staging ---- */

int32_t sg_tx_alloc(uint64_t ring, bool large) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return -EINVAL;
    }
    if (large) {
        if (s->tx_large_free_top == 0u) {
            return -ENOMEM;
        }
        uint16_t idx = s->tx_large_free[--s->tx_large_free_top];
        s->tx_large_used[idx] = 1u;
        s->tx_large_in_use++;
        memset(&s->tx_large_descs[idx], 0, sizeof(sg_tx_desc_t));
        return (int32_t)((uint32_t)idx | SG_TX_LARGE_BIT);
    }
    if (s->tx_small_free_top == 0u) {
        return -ENOMEM;
    }
    uint16_t idx = s->tx_small_free[--s->tx_small_free_top];
    s->tx_small_used[idx] = 1u;
    s->tx_small_in_use++;
    memset(&s->tx_small_descs[idx], 0, sizeof(sg_tx_desc_t));
    return (int32_t)idx;
}

void sg_tx_free(uint64_t ring, uint16_t tx_id) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return;
    }
    if ((tx_id & SG_TX_LARGE_BIT) != 0u) {
        uint16_t idx = (uint16_t)(tx_id & ~SG_TX_LARGE_BIT);
        if (idx >= s->tx_large_count || s->tx_large_used[idx] == 0u) {
            return;
        }
        s->tx_large_used[idx] = 0u;
        s->tx_large_free[s->tx_large_free_top++] = idx;
        s->tx_large_in_use--;
        return;
    }
    if (tx_id >= s->tx_small_count || s->tx_small_used[tx_id] == 0u) {
        return;
    }
    s->tx_small_used[tx_id] = 0u;
    s->tx_small_free[s->tx_small_free_top++] = tx_id;
    s->tx_small_in_use--;
}

uint32_t sg_tx_capacity(uint64_t ring, uint16_t tx_id) {
    sg_shard_ring_t *s = as_shard(ring);
    uint32_t cap = 0u;
    if (!resolve_tx_buf(s, tx_id, NULL, &cap, NULL)) {
        return 0u;
    }
    return cap;
}

int32_t sg_tx_write(uint64_t ring, uint16_t tx_id, uint32_t offset, sg_csl_u8 src) {
    sg_shard_ring_t *s = as_shard(ring);
    uint8_t *base = NULL;
    uint32_t cap = 0u;
    if (!resolve_tx_buf(s, tx_id, &base, &cap, NULL) || src.len < 0 || offset > cap) {
        return -EINVAL;
    }
    if (src.len == 0) {
        return 0;
    }
    if (src.data == NULL) {
        return -EINVAL;
    }
    if ((uint64_t)src.len > (uint64_t)(cap - offset)) {
        return -ENOSPC;
    }
    memcpy(base + offset, src.data, (size_t)src.len);
    return (int32_t)src.len;
}

int32_t sg_copy_rx_to_tx(uint64_t ring, uint16_t rx_id, uint32_t rx_off,
                         uint16_t tx_id, uint32_t tx_off, uint32_t len) {
    sg_shard_ring_t *s = as_shard(ring);
    uint8_t *tx_base = NULL;
    uint32_t tx_cap = 0u;
    if (s == NULL || rx_id >= s->rx_total ||
        !resolve_tx_buf(s, tx_id, &tx_base, &tx_cap, NULL)) {
        return -EINVAL;
    }
    if (rx_off > s->rx_size || len > s->rx_size - rx_off) {
        return -EINVAL;
    }
    if (tx_off > tx_cap || len > tx_cap - tx_off) {
        return -ENOSPC;
    }
    if (len > 0u) {
        const uint8_t *rx_base = s->rx_arena + (size_t)rx_id * (size_t)s->rx_size;
        memcpy(tx_base + tx_off, rx_base + rx_off, len);
    }
    return (int32_t)len;
}

int32_t sg_tx_iov_reset(uint64_t ring, uint16_t tx_id) {
    sg_shard_ring_t *s = as_shard(ring);
    sg_tx_desc_t *desc = NULL;
    if (!resolve_tx_buf(s, tx_id, NULL, NULL, &desc)) {
        return -EINVAL;
    }
    desc->iov_count = 0u;
    return 0;
}

int32_t sg_tx_iov_push(uint64_t ring, uint16_t tx_id, uint8_t src_kind,
                       uint16_t buf_id, uint32_t offset, uint32_t len) {
    sg_shard_ring_t *s = as_shard(ring);
    sg_tx_desc_t *desc = NULL;
    if (!resolve_tx_buf(s, tx_id, NULL, NULL, &desc)) {
        return -EINVAL;
    }
    if (desc->iov_count >= SG_MAX_IOV) {
        return -ENOSPC;
    }

    uint8_t *base = NULL;
    uint32_t cap = 0u;
    if (src_kind == 0u) {
        if (!resolve_tx_buf(s, buf_id, &base, &cap, NULL)) {
            return -EINVAL;
        }
    } else if (src_kind == 1u) {
        if (buf_id >= s->rx_total) {
            return -EINVAL;
        }
        base = s->rx_arena + (size_t)buf_id * (size_t)s->rx_size;
        cap = s->rx_size;
    } else if (src_kind == 2u) {
        if (buf_id >= s->dma_count) {
            return -EINVAL;
        }
        base = s->dma_arena + (size_t)buf_id * (size_t)s->dma_size;
        cap = s->dma_size;
    } else {
        return -EINVAL;
    }

    if (offset > cap || len > cap - offset) {
        return -EINVAL;
    }

    desc->iov[desc->iov_count].iov_base = base + offset;
    desc->iov[desc->iov_count].iov_len = len;
    desc->iov_count++;
    return 0;
}

static bool append_cmsg(uint8_t *buf, size_t cap, size_t *used,
                        int level, int type, const void *data, size_t data_len) {
    size_t space = CMSG_SPACE(data_len);
    if (*used + space > cap) {
        return false;
    }
    struct cmsghdr *ch = (struct cmsghdr *)(buf + *used);
    memset(ch, 0, space);
    ch->cmsg_level = level;
    ch->cmsg_type = type;
    ch->cmsg_len = CMSG_LEN(data_len);
    memcpy(CMSG_DATA(ch), data, data_len);
    *used += space;
    return true;
}

int32_t sg_tx_set_dgram(uint64_t ring, uint16_t tx_id,
                        uint8_t dst_family, sg_csl_u8 dst_ip, uint16_t dst_port,
                        uint8_t src_family, sg_csl_u8 src_ip,
                        uint8_t ecn, uint16_t gso_size) {
    sg_shard_ring_t *s = as_shard(ring);
    sg_tx_desc_t *desc = NULL;
    if (!resolve_tx_buf(s, tx_id, NULL, NULL, &desc)) {
        return -EINVAL;
    }

    memset(&desc->msg, 0, sizeof(desc->msg));
    memset(&desc->addr, 0, sizeof(desc->addr));
    memset(desc->cmsg, 0, sizeof(desc->cmsg));

    if (dst_family == SG_AF_NONE) {
        desc->msg.msg_name = NULL;
        desc->msg.msg_namelen = 0;
    } else {
        socklen_t slen = 0;
        int32_t rc = fill_sockaddr(dst_family, dst_ip, dst_port, &desc->addr, &slen);
        if (rc < 0) {
            return rc;
        }
        desc->msg.msg_name = &desc->addr;
        desc->msg.msg_namelen = slen;
    }

    size_t cmsg_used = 0u;

    if (gso_size > 0u) {
        uint16_t gs = gso_size;
        if (!append_cmsg(desc->cmsg, sizeof(desc->cmsg), &cmsg_used,
                         SOL_UDP, UDP_SEGMENT, &gs, sizeof(gs))) {
            return -ENOSPC;
        }
    }

    if (ecn > 0u) {
        uint8_t af = (dst_family != SG_AF_NONE) ? dst_family : src_family;
        int val = (int)(ecn & 0x03u);
        if (af == SG_AF_V4) {
            if (!append_cmsg(desc->cmsg, sizeof(desc->cmsg), &cmsg_used,
                             IPPROTO_IP, IP_TOS, &val, sizeof(val))) {
                return -ENOSPC;
            }
        } else if (af == SG_AF_V6) {
            if (!append_cmsg(desc->cmsg, sizeof(desc->cmsg), &cmsg_used,
                             IPPROTO_IPV6, IPV6_TCLASS, &val, sizeof(val))) {
                return -ENOSPC;
            }
        } else {
            return -EAFNOSUPPORT;
        }
    }

    if (src_family == SG_AF_V4) {
        if (src_ip.data == NULL || src_ip.len < 4) {
            return -EINVAL;
        }
        struct in_pktinfo pi;
        memset(&pi, 0, sizeof(pi));
        memcpy(&pi.ipi_spec_dst, src_ip.data, 4u);
        if (!append_cmsg(desc->cmsg, sizeof(desc->cmsg), &cmsg_used,
                         IPPROTO_IP, IP_PKTINFO, &pi, sizeof(pi))) {
            return -ENOSPC;
        }
    } else if (src_family == SG_AF_V6) {
        if (src_ip.data == NULL || src_ip.len < 16) {
            return -EINVAL;
        }
        struct in6_pktinfo pi6;
        memset(&pi6, 0, sizeof(pi6));
        memcpy(&pi6.ipi6_addr, src_ip.data, 16u);
        if (!append_cmsg(desc->cmsg, sizeof(desc->cmsg), &cmsg_used,
                         IPPROTO_IPV6, IPV6_PKTINFO, &pi6, sizeof(pi6))) {
            return -ENOSPC;
        }
    } else if (src_family != SG_AF_NONE) {
        return -EAFNOSUPPORT;
    }

    if (cmsg_used > 0u) {
        desc->msg.msg_control = desc->cmsg;
        desc->msg.msg_controllen = cmsg_used;
    } else {
        desc->msg.msg_control = NULL;
        desc->msg.msg_controllen = 0u;
    }
    return 0;
}

/* ---- 4 KiB-aligned DMA disk slab ---- */

int32_t sg_dma_alloc(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return -EINVAL;
    }
    if (s->dma_free_top == 0u) {
        return -ENOMEM;
    }
    uint16_t idx = s->dma_free[--s->dma_free_top];
    s->dma_used[idx] = 1u;
    s->dma_in_use++;
    return (int32_t)idx;
}

void sg_dma_free(uint64_t ring, uint16_t dma_id) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || dma_id >= s->dma_count || s->dma_used[dma_id] == 0u) {
        return;
    }
    s->dma_used[dma_id] = 0u;
    s->dma_free[s->dma_free_top++] = dma_id;
    s->dma_in_use--;
}

uint32_t sg_dma_capacity(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    return (s != NULL) ? s->dma_size : 0u;
}

int32_t sg_dma_read(uint64_t ring, uint16_t dma_id, uint32_t offset, sg_sl_u8 dst) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || dma_id >= s->dma_count || dst.len < 0 || offset > s->dma_size) {
        return -EINVAL;
    }
    if (dst.len == 0) {
        return 0;
    }
    if (dst.data == NULL) {
        return -EINVAL;
    }
    uint32_t avail = s->dma_size - offset;
    uint32_t n = ((uint64_t)dst.len < (uint64_t)avail) ? (uint32_t)dst.len : avail;
    if (n > 0u) {
        const uint8_t *src = s->dma_arena + (size_t)dma_id * (size_t)s->dma_size + offset;
        memcpy(dst.data, src, n);
    }
    return (int32_t)n;
}

int32_t sg_dma_write(uint64_t ring, uint16_t dma_id, uint32_t offset, sg_csl_u8 src) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || dma_id >= s->dma_count || src.len < 0 || offset > s->dma_size) {
        return -EINVAL;
    }
    if (src.len == 0) {
        return 0;
    }
    if (src.data == NULL) {
        return -EINVAL;
    }
    if ((uint64_t)src.len > (uint64_t)(s->dma_size - offset)) {
        return -ENOSPC;
    }
    uint8_t *dst = s->dma_arena + (size_t)dma_id * (size_t)s->dma_size + offset;
    memcpy(dst, src.data, (size_t)src.len);
    return (int32_t)src.len;
}

/* ---- SQE submission ---- */

int32_t sg_submit_accept(uint64_t ring, uint32_t target_ring, int32_t listen_fd,
                         bool listen_fixed, bool multishot, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || listen_fd < 0) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfd = sg_resolve_fd(s, listen_fd, listen_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_ACCEPT;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->multishot = multishot ? 1u : 0u;
        op->poll_mask = POLLIN;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }
    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = IORING_OP_ACCEPT;
    sqe->fd = listen_fd;
    sqe->flags = listen_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe->accept_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
    if (multishot) {
        sqe->ioprio |= IORING_ACCEPT_MULTISHOT;
    }
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_connect(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                          uint8_t family, sg_csl_u8 ip, uint16_t port, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0) {
        return -EINVAL;
    }

    struct sockaddr_storage tmp;
    socklen_t slen = 0;
    int32_t rc = fill_sockaddr(family, ip, port, &tmp, &slen);
    if (rc < 0) {
        return rc;
    }

    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        uint32_t slot = s->connect_addr_cursor++ & SG_CONNECT_POOL_MSK;
        s->connect_addrs[slot] = tmp;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_CONNECT;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->poll_mask = POLLOUT;
        op->connect_addr_idx = slot;
        op->connect_addr_len = slen;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }

    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }

    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }

    uint32_t slot = s->connect_addr_cursor++ & SG_CONNECT_POOL_MSK;
    s->connect_addrs[slot] = tmp;

    sqe->opcode = IORING_OP_CONNECT;
    sqe->fd = fd;
    sqe->flags = is_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe->addr = (uint64_t)(uintptr_t)&s->connect_addrs[slot];
    sqe->off = (uint64_t)slen;
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_recv(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                       bool multishot, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        if (s->rx_total == 0u) return -EINVAL;
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_RECV;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->multishot = multishot ? 1u : 0u;
        op->poll_mask = POLLIN;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL || !r->pbuf_registered) {
        return -EINVAL;
    }
    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = IORING_OP_RECV;
    sqe->fd = fd;
    sqe->flags = (uint8_t)((is_fixed ? IOSQE_FIXED_FILE : 0u) | IOSQE_BUFFER_SELECT);
    sqe->buf_group = 0u;
    sqe->addr = 0u;
    sqe->len = 0u;
    if (multishot) {
        sqe->ioprio |= IORING_RECV_MULTISHOT;
    }
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_send(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                       uint16_t tx_id, uint32_t offset, uint32_t len, uint8_t flags,
                       uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    uint8_t *base = NULL;
    uint32_t cap = 0u;
    if (s == NULL || fd < 0 || !resolve_tx_buf(s, tx_id, &base, &cap, NULL)) {
        return -EINVAL;
    }
    if (offset > cap || len > cap - offset) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_SEND;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->tx_id = tx_id;
        op->offset = offset;
        op->len = len;
        op->send_flags = flags;
        op->poll_mask = POLLOUT;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }

    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = ((flags & SG_SEND_F_ZC) != 0u) ? IORING_OP_SEND_ZC : IORING_OP_SEND;
    sqe->fd = fd;
    sqe->flags = is_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe->addr = (uint64_t)(uintptr_t)(base + offset);
    sqe->len = len;
    sqe->msg_flags = MSG_NOSIGNAL | (((flags & SG_SEND_F_MORE) != 0u) ? MSG_MORE : 0u);
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_send_iov(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                           uint16_t tx_id, uint8_t flags, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    sg_tx_desc_t *desc = NULL;
    if (s == NULL || fd < 0 || !resolve_tx_buf(s, tx_id, NULL, NULL, &desc)) {
        return -EINVAL;
    }
    if (desc->iov_count == 0u || desc->iov_count > SG_MAX_IOV) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_SEND_IOV;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->tx_id = tx_id;
        op->send_flags = flags;
        op->poll_mask = POLLOUT;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }

    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }

    memset(&desc->msg, 0, sizeof(desc->msg));
    desc->msg.msg_iov = desc->iov;
    desc->msg.msg_iovlen = desc->iov_count;

    sqe->opcode = ((flags & SG_SEND_F_ZC) != 0u) ? IORING_OP_SENDMSG_ZC : IORING_OP_SENDMSG;
    sqe->fd = fd;
    sqe->flags = is_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe->addr = (uint64_t)(uintptr_t)&desc->msg;
    sqe->len = 1u;
    sqe->msg_flags = MSG_NOSIGNAL | (((flags & SG_SEND_F_MORE) != 0u) ? MSG_MORE : 0u);
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_recvmsg(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                          bool multishot, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        if (s->rx_total == 0u) return -EINVAL;
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_RECVMSG;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        /* Match io_uring multishot recvmsg contract */
        (void)multishot;
        op->multishot = 1u;
        op->poll_mask = POLLIN;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL || !r->pbuf_registered) {
        return -EINVAL;
    }

    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }

    /*
     * Linux io_uring only emits struct io_uring_recvmsg_out into PBUF_RING
     * buffers (with msg_iov == NULL, msg_iovlen == 0) when IORING_RECV_MULTISHOT
     * is set; single-shot IORING_OP_RECVMSG rejects msg_iovlen == 0 with -EINVAL.
     */
    (void)multishot;

    sqe->opcode = IORING_OP_RECVMSG;
    sqe->fd = fd;
    sqe->flags = (uint8_t)((is_fixed ? IOSQE_FIXED_FILE : 0u) | IOSQE_BUFFER_SELECT);
    sqe->buf_group = 0u;
    sqe->addr = (uint64_t)(uintptr_t)&s->recvmsg_tmpl;
    sqe->len = 1u;
    sqe->ioprio = IORING_RECV_MULTISHOT;
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_sendmsg(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                          uint16_t tx_id, uint32_t len, uint8_t flags, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    uint8_t *base = NULL;
    uint32_t cap = 0u;
    sg_tx_desc_t *desc = NULL;
    if (s == NULL || fd < 0 || !resolve_tx_buf(s, tx_id, &base, &cap, &desc)) {
        return -EINVAL;
    }
    if (len > cap) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_SENDMSG;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->tx_id = tx_id;
        op->len = len;
        op->send_flags = flags;
        op->poll_mask = POLLOUT;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }

    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }

    desc->iov[0].iov_base = base;
    desc->iov[0].iov_len = len;
    desc->iov_count = 1u;
    desc->msg.msg_iov = desc->iov;
    desc->msg.msg_iovlen = 1u;
    desc->msg.msg_flags = 0;

    sqe->opcode = ((flags & SG_SEND_F_ZC) != 0u) ? IORING_OP_SENDMSG_ZC : IORING_OP_SENDMSG;
    sqe->fd = fd;
    sqe->flags = is_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe->addr = (uint64_t)(uintptr_t)&desc->msg;
    sqe->len = 1u;
    sqe->msg_flags = MSG_NOSIGNAL | (((flags & SG_SEND_F_MORE) != 0u) ? MSG_MORE : 0u);
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_splice(uint64_t ring, uint32_t target_ring,
                         int32_t file_fd, bool file_fixed, uint64_t file_off,
                         int32_t sock_fd, bool sock_fixed, uint32_t len,
                         uint64_t mid_ud, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || file_fd < 0 || sock_fd < 0 ||
        s->splice_pipe[0] < 0 || s->splice_pipe[1] < 0) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfile = sg_resolve_fd(s, file_fd, file_fixed);
        int32_t rsock = sg_resolve_fd(s, sock_fd, sock_fixed);
        if (rfile < 0) return rfile;
        if (rsock < 0) return rsock;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_SPLICE;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->file_fd = rfile;
        op->file_off = file_off;
        op->fd = rsock;
        op->len = len;
        op->poll_mask = POLLOUT;
        op->splice_mid_ud = mid_ud;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }

    int32_t rc = raw_ring_ensure_sqes(r, 2u);
    if (rc < 0) {
        return rc;
    }

    /* SQE 1: file_fd -> pipe[1], linked to SQE 2 */
    struct io_uring_sqe *sqe1 = raw_ring_alloc_sqe_unchecked(r);
    sqe1->opcode = IORING_OP_SPLICE;
    sqe1->fd = s->splice_pipe[1];
    sqe1->flags = IOSQE_IO_LINK;
    sqe1->off = (uint64_t)-1;
    sqe1->splice_fd_in = file_fd;
    sqe1->splice_off_in = file_off;
    sqe1->len = len;
    sqe1->splice_flags = SPLICE_F_MOVE | (file_fixed ? SPLICE_F_FD_IN_FIXED : 0u);
    sqe1->user_data = mid_ud;

    /* SQE 2: pipe[0] -> sock_fd */
    struct io_uring_sqe *sqe2 = raw_ring_alloc_sqe_unchecked(r);
    sqe2->opcode = IORING_OP_SPLICE;
    sqe2->fd = sock_fd;
    sqe2->flags = sock_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe2->off = (uint64_t)-1;
    sqe2->splice_fd_in = s->splice_pipe[0];
    sqe2->splice_off_in = (uint64_t)-1;
    sqe2->len = len;
    sqe2->splice_flags = SPLICE_F_MOVE;
    sqe2->user_data = user_data;
    return 0;
}

int32_t sg_submit_disk_read(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                            uint16_t dma_id, uint64_t offset, uint32_t len, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0 || dma_id >= s->dma_count || len > s->dma_size) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_DISK_READ;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->dma_id = dma_id;
        op->file_off = offset;
        op->len = len;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }

    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = IORING_OP_READ;
    sqe->fd = fd;
    sqe->flags = is_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe->addr = (uint64_t)(uintptr_t)(s->dma_arena + (size_t)dma_id * (size_t)s->dma_size);
    sqe->len = len;
    sqe->off = offset;
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_disk_write(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                             uint16_t dma_id, uint64_t offset, uint32_t len, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0 || dma_id >= s->dma_count || len > s->dma_size) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_DISK_WRITE;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->dma_id = dma_id;
        op->file_off = offset;
        op->len = len;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }

    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = IORING_OP_WRITE;
    sqe->fd = fd;
    sqe->flags = is_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe->addr = (uint64_t)(uintptr_t)(s->dma_arena + (size_t)dma_id * (size_t)s->dma_size);
    sqe->len = len;
    sqe->off = offset;
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_fsync(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                        bool datasync, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t rfd = sg_resolve_fd(s, fd, is_fixed);
        if (rfd < 0) return rfd;
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_FSYNC;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = rfd;
        op->datasync = datasync ? 1u : 0u;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }
    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = IORING_OP_FSYNC;
    sqe->fd = fd;
    sqe->flags = is_fixed ? IOSQE_FIXED_FILE : 0u;
    sqe->fsync_flags = datasync ? IORING_FSYNC_DATASYNC : 0u;
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_poll_add(uint64_t ring, uint32_t target_ring, int32_t fd,
                           uint32_t poll_mask, bool multishot, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0) {
        return -EINVAL;
    }
    if (s->backend != SG_BACKEND_IO_URING) {
        int32_t idx = sg_op_alloc(s);
        if (idx < 0) return idx;
        sg_pending_op_t *op = &s->ops[idx];
        op->kind = SG_OP_POLL_ADD;
        op->target_ring = sg_normalize_target_ring(s, target_ring);
        op->fd = fd;
        op->poll_mask = poll_mask;
        op->multishot = multishot ? 1u : 0u;
        op->user_data = user_data;
        return soft_enqueue_op(s, (uint32_t)idx);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }
    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = fd;
    sqe->poll32_events = poll_events_to_uring(poll_mask);
    if (multishot) {
        sqe->len = IORING_POLL_ADD_MULTI;
    }
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_cancel(uint64_t ring, uint32_t target_ring, uint64_t target_ud, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return -EINVAL;
    }
    if (s->backend == SG_BACKEND_EPOLL) {
        return sg_epoll_cancel(s, target_ring, target_ud, user_data);
    }
    if (s->backend == SG_BACKEND_LINUX_AIO) {
        return sg_aio_cancel(s, target_ring, target_ud, user_data);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }
    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = IORING_OP_ASYNC_CANCEL;
    sqe->addr = target_ud;
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_submit_close(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL || fd < 0) {
        return -EINVAL;
    }
    if (s->backend == SG_BACKEND_EPOLL) {
        return sg_epoll_close_fd(s, target_ring, fd, is_fixed, user_data);
    }
    if (s->backend == SG_BACKEND_LINUX_AIO) {
        return sg_aio_close_fd(s, target_ring, fd, is_fixed, user_data);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }
    int32_t err = 0;
    struct io_uring_sqe *sqe = raw_ring_get_sqe(r, &err);
    if (sqe == NULL) {
        return err;
    }
    sqe->opcode = IORING_OP_CLOSE;
    if (is_fixed) {
        /* Direct/fixed descriptor close uses 1-based file_index and forbids IOSQE_FIXED_FILE. */
        sqe->fd = 0;
        sqe->file_index = (uint32_t)fd + 1u;
    } else {
        sqe->fd = fd;
        sqe->file_index = 0u;
    }
    sqe->user_data = user_data;
    return 0;
}

int32_t sg_arm_latency_poll(uint64_t ring, uint64_t user_data) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return -ENOENT;
    }
    if (s->backend == SG_BACKEND_EPOLL) {
        return sg_epoll_arm_latency_poll(s, user_data);
    }
    if (s->backend == SG_BACKEND_LINUX_AIO) {
        return sg_aio_arm_latency_poll(s, user_data);
    }
    if (!s->main_ring.active || !s->latency_ring.active || s->latency_ring.fd < 0) {
        return -ENOENT;
    }
    return sg_submit_poll_add(ring, SG_RING_MAIN, s->latency_ring.fd, POLLIN, false, user_data);
}

/* ---- Zero-syscall CQ check, reaping, and timed wait ---- */

bool sg_ring_has_cqes(uint64_t ring, uint32_t target_ring) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return false;
    }
    if (s->backend == SG_BACKEND_EPOLL) {
        return sg_epoll_has_cqes(s, target_ring);
    }
    if (s->backend == SG_BACKEND_LINUX_AIO) {
        return sg_aio_has_cqes(s, target_ring);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return false;
    }
    uint32_t head = atomic_load_explicit(r->cq_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(r->cq_tail, memory_order_acquire);
    if (tail != head) {
        return true;
    }
    uint32_t flags = atomic_load_explicit(r->sq_flags, memory_order_acquire);
    return (flags & (IORING_SQ_TASKRUN | IORING_SQ_CQ_OVERFLOW)) != 0u;
}

int32_t sg_ring_submit(uint64_t ring, uint32_t target_ring) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return -EINVAL;
    }
    if (s->backend == SG_BACKEND_EPOLL) {
        return sg_epoll_submit(s, target_ring);
    }
    if (s->backend == SG_BACKEND_LINUX_AIO) {
        return sg_aio_submit(s, target_ring);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }
    return raw_ring_submit(r);
}

static int32_t raw_ring_reap(sg_raw_ring_t *r,
                             sg_sl_u64 out_ud, sg_sl_i32 out_res,
                             sg_sl_u32 out_flags, sg_sl_u16 out_bid) {
    if (out_ud.len < 0 || out_res.len < 0 || out_flags.len < 0 || out_bid.len < 0) {
        return -EINVAL;
    }
    int64_t max_n = out_ud.len;
    if (out_res.len < max_n) {
        max_n = out_res.len;
    }
    if (out_flags.len < max_n) {
        max_n = out_flags.len;
    }
    if (out_bid.len < max_n) {
        max_n = out_bid.len;
    }
    if (max_n == 0) {
        return 0;
    }
    if (out_ud.data == NULL || out_res.data == NULL ||
        out_flags.data == NULL || out_bid.data == NULL) {
        return -EINVAL;
    }
    if (max_n > INT32_MAX) {
        max_n = INT32_MAX;
    }

    uint32_t head = atomic_load_explicit(r->cq_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(r->cq_tail, memory_order_acquire);
    int32_t count = 0;

    while (head != tail && count < (int32_t)max_n) {
        const struct io_uring_cqe *cqe = &r->cqes[head & r->cq_mask];
        uint32_t f = cqe->flags;
        out_ud.data[count] = cqe->user_data;
        out_res.data[count] = cqe->res;
        out_flags.data[count] = f & 0xffffu;
        out_bid.data[count] = ((f & IORING_CQE_F_BUFFER) != 0u)
                                  ? (uint16_t)(f >> IORING_CQE_BUFFER_SHIFT)
                                  : 0u;
        head++;
        count++;
    }

    if (count > 0) {
        atomic_store_explicit(r->cq_head, head, memory_order_release);
    }
    return count;
}

int32_t sg_ring_reap(uint64_t ring, uint32_t target_ring,
                     sg_sl_u64 out_ud, sg_sl_i32 out_res,
                     sg_sl_u32 out_flags, sg_sl_u16 out_bid) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return -EINVAL;
    }
    if (s->backend == SG_BACKEND_EPOLL) {
        return sg_epoll_reap(s, target_ring, out_ud, out_res, out_flags, out_bid);
    }
    if (s->backend == SG_BACKEND_LINUX_AIO) {
        return sg_aio_reap(s, target_ring, out_ud, out_res, out_flags, out_bid);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }
    uint32_t sq_flags = atomic_load_explicit(r->sq_flags, memory_order_acquire);
    if ((sq_flags & (IORING_SQ_TASKRUN | IORING_SQ_CQ_OVERFLOW)) != 0u ||
        (r->setup_flags & IORING_SETUP_IOPOLL) != 0u) {
        (void)sys_io_uring_enter(r->fd, 0u, 0u, IORING_ENTER_GETEVENTS, NULL, 0u);
    }
    return raw_ring_reap(r, out_ud, out_res, out_flags, out_bid);
}

int32_t sg_ring_submit_and_wait(uint64_t ring, uint32_t target_ring,
                                uint32_t min_complete, uint64_t timeout_ns,
                                sg_sl_u64 out_ud, sg_sl_i32 out_res,
                                sg_sl_u32 out_flags, sg_sl_u16 out_bid) {
    sg_shard_ring_t *s = as_shard(ring);
    if (s == NULL) {
        return -EINVAL;
    }
    if (s->backend == SG_BACKEND_EPOLL) {
        return sg_epoll_submit_and_wait(s, target_ring, min_complete, timeout_ns,
                                        out_ud, out_res, out_flags, out_bid);
    }
    if (s->backend == SG_BACKEND_LINUX_AIO) {
        return sg_aio_submit_and_wait(s, target_ring, min_complete, timeout_ns,
                                      out_ud, out_res, out_flags, out_bid);
    }
    sg_raw_ring_t *r = select_ring(s, target_ring);
    if (r == NULL) {
        return -EINVAL;
    }
    if (out_ud.len < 0 || out_res.len < 0 || out_flags.len < 0 || out_bid.len < 0) {
        return -EINVAL;
    }

    atomic_store_explicit(r->sq_tail, r->sq_local_tail, memory_order_release);
    uint32_t khead = atomic_load_explicit(r->sq_head, memory_order_acquire);
    uint32_t to_submit = r->sq_local_tail - khead;

    uint32_t cq_head = atomic_load_explicit(r->cq_head, memory_order_relaxed);
    uint32_t cq_tail = atomic_load_explicit(r->cq_tail, memory_order_acquire);
    uint32_t ready = cq_tail - cq_head;
    uint32_t sq_flags = atomic_load_explicit(r->sq_flags, memory_order_acquire);

    bool need_wait = (min_complete > 0u && ready < min_complete);
    bool need_getevents = need_wait ||
                          ((sq_flags & (IORING_SQ_TASKRUN | IORING_SQ_CQ_OVERFLOW)) != 0u) ||
                          ((r->setup_flags & IORING_SETUP_IOPOLL) != 0u && ready == 0u);

    int enter_ret = 0;
    if (to_submit > 0u || need_getevents) {
        uint32_t enter_flags = need_getevents ? IORING_ENTER_GETEVENTS : 0u;
        uint32_t wait_nr = need_wait ? min_complete : 0u;

        if (need_wait && timeout_ns > 0u && (r->features & IORING_FEAT_EXT_ARG) != 0u) {
            struct __kernel_timespec ts;
            ts.tv_sec = (__kernel_time64_t)(timeout_ns / 1000000000ULL);
            ts.tv_nsec = (long long)(timeout_ns % 1000000000ULL);

            struct io_uring_getevents_arg arg;
            memset(&arg, 0, sizeof(arg));
            arg.ts = (uint64_t)(uintptr_t)&ts;

            enter_flags |= IORING_ENTER_EXT_ARG;
            enter_ret = sys_io_uring_enter(r->fd, to_submit, wait_nr,
                                           enter_flags, &arg, sizeof(arg));
        } else {
            enter_ret = sys_io_uring_enter(r->fd, to_submit, wait_nr,
                                           enter_flags, NULL, 0u);
        }
    }

    int32_t reaped = raw_ring_reap(r, out_ud, out_res, out_flags, out_bid);
    if (reaped < 0) {
        return reaped;
    }
    if (reaped > 0) {
        return reaped;
    }
    if (enter_ret < 0) {
        return (int32_t)enter_ret;
    }
    if (need_wait && timeout_ns > 0u) {
        return -ETIME;
    }
    return 0;
}

/* ---- Slab utilization stats ---- */

uint32_t sg_tx_small_in_use(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    return (s != NULL) ? s->tx_small_in_use : 0u;
}

uint32_t sg_tx_large_in_use(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    return (s != NULL) ? s->tx_large_in_use : 0u;
}

uint32_t sg_dma_in_use(uint64_t ring) {
    sg_shard_ring_t *s = as_shard(ring);
    return (s != NULL) ? s->dma_in_use : 0u;
}
