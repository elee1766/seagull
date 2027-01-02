#ifndef SEAGULL_RING_INTERNAL_H
#define SEAGULL_RING_INTERNAL_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_uring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/aio_abi.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif

#define SG_MAX_IOV          8u
#define SG_CMSG_CAP         128u
#define SG_CONNECT_POOL_SZ  64u
#define SG_CONNECT_POOL_MSK (SG_CONNECT_POOL_SZ - 1u)
#define SG_PBUF_MAX_ENTRIES 32768u
#define SG_DMA_ALIGN        4096u
#define SG_NUM_RINGS        3u

/* Internal op kinds for epoll & linux-aio pending operations */
enum sg_op_kind {
    SG_OP_NONE       = 0,
    SG_OP_ACCEPT     = 1,
    SG_OP_CONNECT    = 2,
    SG_OP_RECV       = 3,
    SG_OP_SEND       = 4,
    SG_OP_SEND_IOV   = 5,
    SG_OP_RECVMSG    = 6,
    SG_OP_SENDMSG    = 7,
    SG_OP_SPLICE     = 8,
    SG_OP_DISK_READ  = 9,
    SG_OP_DISK_WRITE = 10,
    SG_OP_FSYNC      = 11,
    SG_OP_POLL_ADD   = 12,
};

typedef struct {
    int       fd;
    uint32_t  features;
    uint32_t  setup_flags;
    bool      active;

    /* mmap regions */
    void     *sq_ptr;
    size_t    sq_mmap_len;
    void     *cq_ptr;
    size_t    cq_mmap_len;
    bool      single_mmap;
    struct io_uring_sqe *sqes;
    size_t    sqes_mmap_len;

    /* SQ ring pointers */
    _Atomic uint32_t *sq_head;
    _Atomic uint32_t *sq_tail;
    _Atomic uint32_t *sq_flags;
    uint32_t *sq_dropped;
    uint32_t *sq_array;
    uint32_t  sq_mask;
    uint32_t  sq_entries;
    uint32_t  sq_local_tail;

    /* CQ ring pointers */
    _Atomic uint32_t *cq_head;
    _Atomic uint32_t *cq_tail;
    uint32_t *cq_overflow;
    struct io_uring_cqe *cqes;
    uint32_t  cq_mask;
    uint32_t  cq_entries;

    /* Kernel-provided RX buffer ring (bgid = 0) */
    struct io_uring_buf_ring *pbuf_ring;
    size_t    pbuf_mmap_len;
    uint32_t  pbuf_entries;
    uint32_t  pbuf_mask;
    uint16_t  pbuf_tail;
    bool      pbuf_registered;

    /* Registered fixed-file table flag */
    bool      files_registered;
} sg_raw_ring_t;

typedef struct {
    struct msghdr           msg;
    struct iovec            iov[SG_MAX_IOV];
    struct sockaddr_storage addr;
    uint8_t                 cmsg[SG_CMSG_CAP] __attribute__((aligned(8)));
    uint32_t                iov_count;
} sg_tx_desc_t;

typedef struct {
    uint64_t ud;
    int32_t  res;
    uint32_t flags;
    uint16_t bid;
    uint16_t _pad;
} sg_soft_cqe_t;

typedef struct {
    sg_soft_cqe_t *items;
    uint32_t       cap;
    uint32_t       mask;
    uint32_t       head;
    uint32_t       tail;
} sg_cqe_q_t;

typedef struct {
    uint8_t  kind;
    uint8_t  active;
    uint8_t  multishot;
    uint8_t  in_kernel;     /* AIO: iocb currently owned by kernel */
    uint8_t  zombie;        /* AIO: canceled while in_kernel; free on reap */
    uint8_t  send_flags;
    uint8_t  datasync;
    uint8_t  connect_started;

    uint32_t gen;
    uint32_t target_ring;
    int32_t  fd;
    uint32_t poll_mask;
    uint64_t user_data;

    /* Op parameters */
    uint16_t tx_id;
    uint16_t dma_id;
    uint32_t offset;
    uint32_t len;
    uint64_t file_off;
    int32_t  file_fd;
    uint32_t splice_pipe_rem;
    uint32_t splice_sent;
    uint64_t splice_mid_ud;
    uint32_t connect_addr_idx;
    socklen_t connect_addr_len;

    /* Stable kernel AIO control block (never relocated while in_kernel) */
    struct iocb aio_cb;
} sg_pending_op_t;

typedef struct sg_shard_ring {
    uint32_t backend;
    bool     enable_latency_ring;
    bool     enable_poll_ring;

    sg_raw_ring_t main_ring;
    sg_raw_ring_t latency_ring;
    sg_raw_ring_t poll_ring;

    /* Unified RX arena partitioned between main_ring [0..main_rx_count) and
       latency_ring [main_rx_count..rx_total). */
    uint8_t  *rx_arena;
    size_t    rx_arena_len;
    bool      rx_external;
    uint32_t  rx_size;
    uint32_t  main_rx_count;
    uint32_t  lat_rx_count;
    uint32_t  rx_total;

    /* Software RX free stack for epoll & linux-aio backends */
    uint16_t *rx_free;
    uint8_t  *rx_used;
    uint32_t  rx_free_top;

    /* Two-tier TX slabs + paired C descriptors */
    uint8_t      *tx_small_arena;
    size_t        tx_small_arena_len;
    bool          tx_small_external;
    uint32_t      tx_small_count;
    uint32_t      tx_small_size;
    sg_tx_desc_t *tx_small_descs;
    uint16_t     *tx_small_free;
    uint8_t      *tx_small_used;
    uint32_t      tx_small_free_top;
    uint32_t      tx_small_in_use;

    uint8_t      *tx_large_arena;
    size_t        tx_large_arena_len;
    bool          tx_large_external;
    uint32_t      tx_large_count;
    uint32_t      tx_large_size;
    sg_tx_desc_t *tx_large_descs;
    uint16_t     *tx_large_free;
    uint8_t      *tx_large_used;
    uint32_t      tx_large_free_top;
    uint32_t      tx_large_in_use;

    /* 4 KiB-aligned DMA disk slab */
    uint8_t  *dma_arena;
    size_t    dma_arena_len;
    bool      dma_external;
    uint32_t  dma_count;
    uint32_t  dma_size;
    uint16_t *dma_free;
    uint8_t  *dma_used;
    uint32_t  dma_free_top;
    uint32_t  dma_in_use;

    /* Sparse fixed file table tracking */
    uint32_t  fixed_files_cap;
    uint32_t *file_free_stack;
    uint8_t  *file_slot_used;
    int32_t  *file_raw_fds;
    uint32_t  file_free_top;

    /* C-owned connect sockaddr pool (never pass stack addresses to kernel) */
    struct sockaddr_storage connect_addrs[SG_CONNECT_POOL_SZ];
    uint32_t                connect_addr_cursor;

    /* Reusable non-blocking pipe pair for zero-copy splice */
    int splice_pipe[2];

    /* Shared C-owned template msghdr for RECVMSG */
    struct msghdr recvmsg_tmpl;

    /* Software CQE queues + pending op pool (epoll & linux-aio) */
    sg_cqe_q_t       cqe_q[SG_NUM_RINGS];
    sg_pending_op_t *ops;
    uint32_t        *op_free;
    uint32_t         op_cap;
    uint32_t         op_free_top;

    /* Latency-ring wakeup notification state (epoll & linux-aio) */
    bool     latency_poll_armed;
    uint64_t latency_poll_ud;

    /* Opaque per-backend context (sg_epoll_ctx_t* or sg_aio_ctx_t*) */
    void *backend_ctx;
} sg_shard_ring_t;

static inline sg_shard_ring_t *sg_as_shard(uint64_t ring) {
    return (sg_shard_ring_t *)(uintptr_t)ring;
}

static inline bool sg_resolve_tx_buf(sg_shard_ring_t *s, uint16_t tx_id,
                                     uint8_t **out_base, uint32_t *out_cap,
                                     sg_tx_desc_t **out_desc) {
    if (s == NULL) {
        return false;
    }
    if ((tx_id & SG_TX_LARGE_BIT) != 0u) {
        uint16_t idx = (uint16_t)(tx_id & ~SG_TX_LARGE_BIT);
        if (idx >= s->tx_large_count || s->tx_large_used[idx] == 0u) {
            return false;
        }
        if (out_base != NULL) *out_base = s->tx_large_arena + (size_t)idx * (size_t)s->tx_large_size;
        if (out_cap  != NULL) *out_cap  = s->tx_large_size;
        if (out_desc != NULL) *out_desc = &s->tx_large_descs[idx];
        return true;
    }
    if (tx_id >= s->tx_small_count || s->tx_small_used[tx_id] == 0u) {
        return false;
    }
    if (out_base != NULL) *out_base = s->tx_small_arena + (size_t)tx_id * (size_t)s->tx_small_size;
    if (out_cap  != NULL) *out_cap  = s->tx_small_size;
    if (out_desc != NULL) *out_desc = &s->tx_small_descs[tx_id];
    return true;
}

static inline uint32_t sg_next_pow2_u32(uint32_t v) {
    if (v <= 1u) return 1u;
    v--;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    return v + 1u;
}

/* ---- Shared software backend helpers (src/sg_backend_common.c) ---- */
int32_t  sg_soft_init(sg_shard_ring_t *s, uint32_t sq_entries);
void     sg_soft_destroy(sg_shard_ring_t *s);

int32_t  sg_resolve_fd(sg_shard_ring_t *s, int32_t fd, bool is_fixed);
int32_t  sg_rx_pop_free(sg_shard_ring_t *s);
void     sg_rx_push_free(sg_shard_ring_t *s, uint16_t rx_id);

bool     sg_cqe_push(sg_shard_ring_t *s, uint32_t target_ring,
                     uint64_t ud, int32_t res, uint32_t flags, uint16_t bid);
uint32_t sg_cqe_count(const sg_shard_ring_t *s, uint32_t target_ring);
int32_t  sg_cqe_pop_batch(sg_shard_ring_t *s, uint32_t target_ring,
                          sg_sl_u64 out_ud, sg_sl_i32 out_res,
                          sg_sl_u32 out_flags, sg_sl_u16 out_bid);

int32_t  sg_op_alloc(sg_shard_ring_t *s);
void     sg_op_free(sg_shard_ring_t *s, uint32_t idx);
int32_t  sg_op_find_ud(const sg_shard_ring_t *s, uint64_t target_ud);
uint32_t sg_normalize_target_ring(const sg_shard_ring_t *s, uint32_t target_ring);

/*
 * Attempt to execute a non-blocking network/poll/splice op.
 * Returns:
 *   0  -> completed (CQE(s) pushed; free op unless *out_rearm is true)
 *   1  -> would block / still pending (*out_rearm is true; poll op->poll_mask)
 */
int32_t  sg_exec_net_op(sg_shard_ring_t *s, sg_pending_op_t *op,
                        uint32_t revents, bool from_poll, bool *out_rearm);

/* ---- epoll backend (src/sg_backend_epoll.c) ---- */
int32_t  sg_epoll_init(sg_shard_ring_t *s, uint32_t sq_entries);
void     sg_epoll_destroy(sg_shard_ring_t *s);
int32_t  sg_epoll_enqueue_op(sg_shard_ring_t *s, uint32_t op_idx);
int32_t  sg_epoll_cancel(sg_shard_ring_t *s, uint32_t target_ring, uint64_t target_ud, uint64_t cancel_ud);
int32_t  sg_epoll_close_fd(sg_shard_ring_t *s, uint32_t target_ring, int32_t fd, bool is_fixed, uint64_t ud);
int32_t  sg_epoll_arm_latency_poll(sg_shard_ring_t *s, uint64_t ud);
bool     sg_epoll_has_cqes(sg_shard_ring_t *s, uint32_t target_ring);
int32_t  sg_epoll_submit(sg_shard_ring_t *s, uint32_t target_ring);
int32_t  sg_epoll_reap(sg_shard_ring_t *s, uint32_t target_ring,
                       sg_sl_u64 out_ud, sg_sl_i32 out_res,
                       sg_sl_u32 out_flags, sg_sl_u16 out_bid);
int32_t  sg_epoll_submit_and_wait(sg_shard_ring_t *s, uint32_t target_ring,
                                  uint32_t min_complete, uint64_t timeout_ns,
                                  sg_sl_u64 out_ud, sg_sl_i32 out_res,
                                  sg_sl_u32 out_flags, sg_sl_u16 out_bid);

/* ---- linux-aio backend (src/sg_backend_aio.c) ---- */
int32_t  sg_aio_init(sg_shard_ring_t *s, uint32_t sq_entries);
void     sg_aio_destroy(sg_shard_ring_t *s);
int32_t  sg_aio_enqueue_op(sg_shard_ring_t *s, uint32_t op_idx);
int32_t  sg_aio_cancel(sg_shard_ring_t *s, uint32_t target_ring, uint64_t target_ud, uint64_t cancel_ud);
int32_t  sg_aio_close_fd(sg_shard_ring_t *s, uint32_t target_ring, int32_t fd, bool is_fixed, uint64_t ud);
int32_t  sg_aio_arm_latency_poll(sg_shard_ring_t *s, uint64_t ud);
bool     sg_aio_has_cqes(sg_shard_ring_t *s, uint32_t target_ring);
int32_t  sg_aio_submit(sg_shard_ring_t *s, uint32_t target_ring);
int32_t  sg_aio_reap(sg_shard_ring_t *s, uint32_t target_ring,
                     sg_sl_u64 out_ud, sg_sl_i32 out_res,
                     sg_sl_u32 out_flags, sg_sl_u16 out_bid);
int32_t  sg_aio_submit_and_wait(sg_shard_ring_t *s, uint32_t target_ring,
                                uint32_t min_complete, uint64_t timeout_ns,
                                sg_sl_u64 out_ud, sg_sl_i32 out_res,
                                sg_sl_u32 out_flags, sg_sl_u16 out_bid);

#endif /* SEAGULL_RING_INTERNAL_H */
