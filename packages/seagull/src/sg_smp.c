#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_smp.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <unistd.h>

#define SG_CACHELINE      64u
#define SG_MIN_RING_BYTES 4096u
#define SG_WRAP_SENTINEL  0xFFFFFFFFu

static inline uint64_t sg_align4(uint64_t n) {
    return (n + 3u) & ~(uint64_t)3u;
}

typedef struct {
    _Alignas(SG_CACHELINE) _Atomic uint64_t tail;
    uint64_t cached_head;
} sg_ring_prod;

typedef struct {
    _Alignas(SG_CACHELINE) _Atomic uint64_t head;
    uint64_t cached_tail;
} sg_ring_cons;

typedef struct {
    sg_ring_prod prod;
    sg_ring_cons cons;
    _Alignas(SG_CACHELINE) uint8_t *buf;
    uint32_t capacity;
    uint32_t mask;
    uint32_t max_payload;
} sg_spsc_ring;

typedef struct {
    _Alignas(SG_CACHELINE) _Atomic uint32_t sleeping;
    int32_t efd;

    _Alignas(SG_CACHELINE) _Atomic uint64_t wakes_issued;
    _Atomic uint64_t wakes_avoided;

    _Alignas(SG_CACHELINE) pthread_mutex_t alien_lock;
    sg_spsc_ring alien_ring;
} sg_smp_shard;

typedef struct {
    uint32_t num_shards;
    uint32_t ring_bytes;
    sg_spsc_ring *rings; /* Indexed by [dst * num_shards + src] */
    sg_smp_shard *shards;
    uint8_t *ring_mem;
    size_t total_buf_bytes;
} sg_smp_mesh;

_Static_assert(sizeof(sg_ring_prod) % SG_CACHELINE == 0, "sg_ring_prod must be cache-line sized");
_Static_assert(sizeof(sg_ring_cons) % SG_CACHELINE == 0, "sg_ring_cons must be cache-line sized");
_Static_assert(sizeof(sg_spsc_ring) % SG_CACHELINE == 0, "sg_spsc_ring must be cache-line sized");
_Static_assert(sizeof(sg_smp_shard) % SG_CACHELINE == 0, "sg_smp_shard must be cache-line sized");

static inline sg_smp_mesh *mesh_from_handle(uint64_t handle) {
    return (sg_smp_mesh *)(uintptr_t)handle;
}

static inline sg_spsc_ring *mesh_ring(sg_smp_mesh *m, uint32_t src_shard, uint32_t dst_shard) {
    return &m->rings[(size_t)dst_shard * (size_t)m->num_shards + (size_t)src_shard];
}

static void spsc_ring_init(sg_spsc_ring *q, uint8_t *buf, uint32_t ring_bytes) {
    atomic_init(&q->prod.tail, 0u);
    q->prod.cached_head = 0u;
    atomic_init(&q->cons.head, 0u);
    q->cons.cached_tail = 0u;
    q->buf = buf;
    q->capacity = ring_bytes;
    q->mask = ring_bytes - 1u;
    /*
     * With a 4-byte wrap sentinel at `off = tail & mask`, wrapping requires
     * `to_end + frame_bytes <= capacity`. Since `to_end <= frame_bytes - 4`
     * whenever wrapping occurs, `frame_bytes <= capacity / 2` guarantees every
     * valid message fits into an empty ring regardless of current head offset.
     */
    q->max_payload = (ring_bytes / 2u) - (uint32_t)sizeof(uint32_t);
}

static inline bool spsc_ring_has_pending(sg_spsc_ring *q) {
    uint64_t head = atomic_load_explicit(&q->cons.head, memory_order_relaxed);
    uint64_t tail = atomic_load_explicit(&q->prod.tail, memory_order_acquire);
    return head != tail;
}

static int32_t spsc_ring_push(sg_spsc_ring *q, sg_csl_u8 payload) {
    if (payload.len <= 0 || payload.data == NULL) {
        return -EINVAL;
    }
    if ((uint64_t)payload.len > (uint64_t)q->max_payload) {
        return -EINVAL;
    }

    const uint32_t msg_len = (uint32_t)payload.len;
    const uint64_t frame_bytes = (uint64_t)sizeof(uint32_t) + sg_align4(msg_len);
    const uint64_t cap = (uint64_t)q->capacity;
    const uint64_t tail = atomic_load_explicit(&q->prod.tail, memory_order_relaxed);
    const uint64_t off = tail & (uint64_t)q->mask;
    const uint64_t to_end = cap - off;
    const bool need_wrap = to_end < frame_bytes;
    const uint64_t need = need_wrap ? (to_end + frame_bytes) : frame_bytes;

    uint64_t free_bytes = cap - (tail - q->prod.cached_head);
    if (free_bytes < need) {
        q->prod.cached_head = atomic_load_explicit(&q->cons.head, memory_order_acquire);
        free_bytes = cap - (tail - q->prod.cached_head);
        if (free_bytes < need) {
            return -EAGAIN;
        }
    }

    uint64_t write_off = off;
    if (need_wrap) {
        const uint32_t sentinel = SG_WRAP_SENTINEL;
        memcpy(q->buf + off, &sentinel, sizeof(sentinel));
        write_off = 0u;
    }

    memcpy(q->buf + write_off, &msg_len, sizeof(msg_len));
    memcpy(q->buf + write_off + sizeof(msg_len), payload.data, msg_len);

    atomic_store_explicit(&q->prod.tail, tail + need, memory_order_release);
    return 0;
}

static int32_t spsc_ring_pop(sg_spsc_ring *q, sg_sl_u8 dst_buf) {
    if (dst_buf.len < 0 || (dst_buf.len > 0 && dst_buf.data == NULL)) {
        return -EINVAL;
    }

    uint64_t head = atomic_load_explicit(&q->cons.head, memory_order_relaxed);
    if (head == q->cons.cached_tail) {
        q->cons.cached_tail = atomic_load_explicit(&q->prod.tail, memory_order_acquire);
        if (head == q->cons.cached_tail) {
            return 0;
        }
    }

    const uint64_t cap = (uint64_t)q->capacity;
    uint64_t msg_head = head;
    uint64_t off = msg_head & (uint64_t)q->mask;
    uint32_t hdr = 0u;
    memcpy(&hdr, q->buf + off, sizeof(hdr));

    if (hdr == SG_WRAP_SENTINEL) {
        msg_head += cap - off;
        if (msg_head == q->cons.cached_tail) {
            /* Unreachable under normal producer framing, handle defensively. */
            atomic_store_explicit(&q->cons.head, msg_head, memory_order_release);
            return 0;
        }
        off = msg_head & (uint64_t)q->mask;
        memcpy(&hdr, q->buf + off, sizeof(hdr));
    }

    if ((int64_t)hdr > dst_buf.len) {
        return -EMSGSIZE;
    }

    memcpy(dst_buf.data, q->buf + off + sizeof(hdr), hdr);

    const uint64_t new_head = msg_head + (uint64_t)sizeof(hdr) + sg_align4(hdr);
    atomic_store_explicit(&q->cons.head, new_head, memory_order_release);
    return (int32_t)hdr;
}

uint64_t sg_smp_create(uint32_t num_shards, uint32_t ring_bytes) {
    if (num_shards == 0u || ring_bytes < SG_MIN_RING_BYTES ||
        (ring_bytes & (ring_bytes - 1u)) != 0u) {
        return 0u;
    }

    const size_t n = (size_t)num_shards;
    if (n > SIZE_MAX / n) {
        return 0u;
    }
    const size_t num_spsc = n * n;
    if (num_spsc > SIZE_MAX - n) {
        return 0u;
    }
    const size_t total_rings = num_spsc + n;
    if (total_rings > SIZE_MAX / (size_t)ring_bytes) {
        return 0u;
    }
    if (num_spsc > SIZE_MAX / sizeof(sg_spsc_ring) ||
        n > SIZE_MAX / sizeof(sg_smp_shard)) {
        return 0u;
    }

    sg_smp_mesh *m = calloc(1u, sizeof(sg_smp_mesh));
    if (!m) {
        return 0u;
    }

    const size_t rings_bytes = num_spsc * sizeof(sg_spsc_ring);
    const size_t shards_bytes = n * sizeof(sg_smp_shard);
    const size_t total_buf_bytes = total_rings * (size_t)ring_bytes;

    m->num_shards = num_shards;
    m->ring_bytes = ring_bytes;
    m->total_buf_bytes = total_buf_bytes;

    m->rings = aligned_alloc(SG_CACHELINE, rings_bytes);
    m->shards = aligned_alloc(SG_CACHELINE, shards_bytes);
    m->ring_mem = mmap(NULL, total_buf_bytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (!m->rings || !m->shards || m->ring_mem == MAP_FAILED) {
        if (m->ring_mem && m->ring_mem != MAP_FAILED) {
            munmap(m->ring_mem, total_buf_bytes);
        }
        free(m->shards);
        free(m->rings);
        free(m);
        return 0u;
    }

    memset(m->rings, 0, rings_bytes);
    memset(m->shards, 0, shards_bytes);

    for (size_t i = 0; i < num_spsc; i++) {
        spsc_ring_init(&m->rings[i], m->ring_mem + i * (size_t)ring_bytes, ring_bytes);
    }

    uint32_t initialized_shards = 0u;
    for (uint32_t i = 0u; i < num_shards; i++) {
        sg_smp_shard *s = &m->shards[i];
        int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (efd < 0) {
            goto fail_shards;
        }
        if (pthread_mutex_init(&s->alien_lock, NULL) != 0) {
            close(efd);
            goto fail_shards;
        }
        s->efd = (int32_t)efd;
        atomic_init(&s->sleeping, 0u);
        atomic_init(&s->wakes_issued, 0u);
        atomic_init(&s->wakes_avoided, 0u);
        spsc_ring_init(&s->alien_ring,
                       m->ring_mem + (num_spsc + (size_t)i) * (size_t)ring_bytes,
                       ring_bytes);
        initialized_shards++;
    }

    return (uint64_t)(uintptr_t)m;

fail_shards:
    for (uint32_t i = 0u; i < initialized_shards; i++) {
        close(m->shards[i].efd);
        pthread_mutex_destroy(&m->shards[i].alien_lock);
    }
    munmap(m->ring_mem, total_buf_bytes);
    free(m->shards);
    free(m->rings);
    free(m);
    return 0u;
}

void sg_smp_destroy(uint64_t mesh) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m) {
        return;
    }

    for (uint32_t i = 0u; i < m->num_shards; i++) {
        if (m->shards[i].efd >= 0) {
            close(m->shards[i].efd);
        }
        pthread_mutex_destroy(&m->shards[i].alien_lock);
    }

    if (m->ring_mem && m->ring_mem != MAP_FAILED) {
        munmap(m->ring_mem, m->total_buf_bytes);
    }
    free(m->shards);
    free(m->rings);
    free(m);
}

int32_t sg_smp_eventfd(uint64_t mesh, uint32_t shard_id) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || shard_id >= m->num_shards) {
        return -EINVAL;
    }
    return m->shards[shard_id].efd;
}

int32_t sg_smp_drain_eventfd(uint64_t mesh, uint32_t shard_id) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || shard_id >= m->num_shards) {
        return -EINVAL;
    }

    uint64_t val = 0u;
    ssize_t n;
    do {
        n = read(m->shards[shard_id].efd, &val, sizeof(val));
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        int err = errno;
        if (err == EAGAIN || err == EWOULDBLOCK) {
            return 0;
        }
        return -err;
    }
    return 0;
}

int32_t sg_smp_push(uint64_t mesh, uint32_t src_shard, uint32_t dst_shard,
                    sg_csl_u8 payload, bool wake_now) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || src_shard >= m->num_shards || dst_shard >= m->num_shards) {
        return -EINVAL;
    }

    int32_t rc = spsc_ring_push(mesh_ring(m, src_shard, dst_shard), payload);
    if (rc == 0 && wake_now) {
        (void)sg_smp_wake(mesh, dst_shard);
    }
    return rc;
}

int32_t sg_smp_wake(uint64_t mesh, uint32_t dst_shard) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || dst_shard >= m->num_shards) {
        return -EINVAL;
    }

    sg_smp_shard *dst = &m->shards[dst_shard];
    atomic_thread_fence(memory_order_seq_cst);

    if (atomic_load_explicit(&dst->sleeping, memory_order_acquire) == 1u &&
        atomic_exchange_explicit(&dst->sleeping, 0u, memory_order_acq_rel) == 1u) {
        const uint64_t one = 1u;
        ssize_t n;
        do {
            n = write(dst->efd, &one, sizeof(one));
        } while (n < 0 && errno == EINTR);

        if (n < 0) {
            int err = errno;
            if (err != EAGAIN && err != EWOULDBLOCK) {
                return -err;
            }
        }
        atomic_fetch_add_explicit(&dst->wakes_issued, 1u, memory_order_relaxed);
        return 1;
    }

    atomic_fetch_add_explicit(&dst->wakes_avoided, 1u, memory_order_relaxed);
    return 0;
}

bool sg_smp_has_pending(uint64_t mesh, uint32_t dst_shard) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || dst_shard >= m->num_shards) {
        return false;
    }

    if (spsc_ring_has_pending(&m->shards[dst_shard].alien_ring)) {
        return true;
    }

    sg_spsc_ring *row = &m->rings[(size_t)dst_shard * (size_t)m->num_shards];
    for (uint32_t src = 0u; src < m->num_shards; src++) {
        if (spsc_ring_has_pending(&row[src])) {
            return true;
        }
    }
    return false;
}

bool sg_smp_prepare_sleep(uint64_t mesh, uint32_t shard_id) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || shard_id >= m->num_shards) {
        return false;
    }

    sg_smp_shard *s = &m->shards[shard_id];
    atomic_store_explicit(&s->sleeping, 1u, memory_order_seq_cst);
    atomic_thread_fence(memory_order_seq_cst);

    if (sg_smp_has_pending(mesh, shard_id)) {
        atomic_store_explicit(&s->sleeping, 0u, memory_order_release);
        return false;
    }
    return true;
}

void sg_smp_mark_awake(uint64_t mesh, uint32_t shard_id) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || shard_id >= m->num_shards) {
        return;
    }
    atomic_store_explicit(&m->shards[shard_id].sleeping, 0u, memory_order_release);
}

int32_t sg_smp_pop_from(uint64_t mesh, uint32_t src_shard, uint32_t dst_shard, sg_sl_u8 dst_buf) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || src_shard >= m->num_shards || dst_shard >= m->num_shards) {
        return -EINVAL;
    }
    return spsc_ring_pop(mesh_ring(m, src_shard, dst_shard), dst_buf);
}

int32_t sg_alien_push(uint64_t mesh, uint32_t dst_shard, sg_csl_u8 payload) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || dst_shard >= m->num_shards) {
        return -EINVAL;
    }

    sg_smp_shard *dst = &m->shards[dst_shard];
    pthread_mutex_lock(&dst->alien_lock);
    int32_t rc = spsc_ring_push(&dst->alien_ring, payload);
    pthread_mutex_unlock(&dst->alien_lock);

    if (rc == 0) {
        (void)sg_smp_wake(mesh, dst_shard);
    }
    return rc;
}

int32_t sg_alien_pop(uint64_t mesh, uint32_t dst_shard, sg_sl_u8 dst_buf) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || dst_shard >= m->num_shards) {
        return -EINVAL;
    }
    return spsc_ring_pop(&m->shards[dst_shard].alien_ring, dst_buf);
}

uint64_t sg_smp_wakes_issued(uint64_t mesh, uint32_t shard_id) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || shard_id >= m->num_shards) {
        return 0u;
    }
    return atomic_load_explicit(&m->shards[shard_id].wakes_issued, memory_order_relaxed);
}

uint64_t sg_smp_wakes_avoided(uint64_t mesh, uint32_t shard_id) {
    sg_smp_mesh *m = mesh_from_handle(mesh);
    if (!m || shard_id >= m->num_shards) {
        return 0u;
    }
    return atomic_load_explicit(&m->shards[shard_id].wakes_avoided, memory_order_relaxed);
}
