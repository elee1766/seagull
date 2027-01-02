#ifndef SEAGULL_URING_H
#define SEAGULL_URING_H

#include "sg_types.h"

/*
 * Seagull raw Linux io_uring shard engine (zero liburing dependency).
 *
 * Per-shard architecture (Seastar + Glommio):
 *  - main_ring:    IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN
 *  - latency_ring: optional high-priority ring whose fd is polled on main_ring when parking
 *  - poll_ring:    optional IORING_SETUP_IOPOLL ring for interrupt-free NVMe O_DIRECT
 *  - PBUF_RING:    kernel-provided RX buffer ring (0 bytes idle per connection)
 *  - TX slabs:     two-tier (small 4 KiB + large 64 KiB) + paired C msghdr/iovec/cmsg descriptors
 *  - DMA slab:     4 KiB page-aligned slab for O_DIRECT file I/O
 *  - FIXED_FILES:  sparse registered file table eliminating fget/fput atomics
 *  - Pipe pool:    reusable pipe fds for zero-copy IORING_OP_SPLICE
 */

/* ---- Ring lifecycle ---- */
/* Return byte offset (0..4095) inside `buf` whose pointer is 4 KiB-aligned for O_DIRECT DMA. */
uint32_t sg_align_offset_4k(sg_sl_u8 buf);

/* Create a shard ring on an explicit backend backed by Goose-owned arenas.
 * Any backing slice with data==NULL or len==0 falls back to C mmap for that tier. */
uint64_t sg_ring_create_backend_external(uint32_t backend,
                                         uint32_t sq_entries,
                                         sg_sl_u8 rx_backing, uint32_t rx_count, uint32_t rx_size,
                                         sg_sl_u8 tx_small_backing, uint32_t tx_small_count, uint32_t tx_small_size,
                                         sg_sl_u8 tx_large_backing, uint32_t tx_large_count, uint32_t tx_large_size,
                                         sg_sl_u8 dma_backing, uint32_t dma_count, uint32_t dma_size,
                                         uint32_t fixed_files_cap,
                                         bool enable_latency_ring,
                                         bool enable_poll_ring);

/* Create a shard ring (auto backend) backed by Goose-owned arenas (zero-copy rx_slice/tx_slice/dma_slice).
 * Any backing slice with data==NULL or len==0 falls back to C mmap for that tier. */
uint64_t sg_ring_create_external(uint32_t sq_entries,
                                 sg_sl_u8 rx_backing, uint32_t rx_count, uint32_t rx_size,
                                 sg_sl_u8 tx_small_backing, uint32_t tx_small_count, uint32_t tx_small_size,
                                 sg_sl_u8 tx_large_backing, uint32_t tx_large_count, uint32_t tx_large_size,
                                 sg_sl_u8 dma_backing, uint32_t dma_count, uint32_t dma_size,
                                 uint32_t fixed_files_cap,
                                 bool enable_latency_ring,
                                 bool enable_poll_ring);

uint64_t sg_ring_create(uint32_t sq_entries,
                        uint32_t rx_count, uint32_t rx_size,
                        uint32_t tx_small_count, uint32_t tx_small_size,
                        uint32_t tx_large_count, uint32_t tx_large_size,
                        uint32_t dma_count, uint32_t dma_size,
                        uint32_t fixed_files_cap,
                        bool enable_latency_ring,
                        bool enable_poll_ring);
uint64_t sg_ring_create_backend(uint32_t backend,
                                uint32_t sq_entries,
                                uint32_t rx_count, uint32_t rx_size,
                                uint32_t tx_small_count, uint32_t tx_small_size,
                                uint32_t tx_large_count, uint32_t tx_large_size,
                                uint32_t dma_count, uint32_t dma_size,
                                uint32_t fixed_files_cap,
                                bool enable_latency_ring,
                                bool enable_poll_ring);
uint32_t sg_ring_backend(uint64_t ring);
void     sg_ring_destroy(uint64_t ring);

/* Opt-in Linux 6.9+ IORING_REGISTER_NAPI busy-poll on main_ring/latency_ring. Returns 0 or -errno. */
int32_t  sg_ring_register_napi(uint64_t ring, uint32_t busy_poll_to_us, bool prefer_busy_poll);

/* ---- Fixed file table (IORING_REGISTER_FILES) ---- */
/* Register an OS fd into a free fixed-file slot on main_ring (and latency_ring/poll_ring). Returns slot >= 0 or -errno. */
int32_t  sg_file_register(uint64_t ring, int32_t fd);
/* Unregister slot (sets to -1 in kernel table; does NOT close OS fd unless already closed). */
int32_t  sg_file_unregister(uint64_t ring, uint32_t file_slot);
/* Allocate a free fixed-file slot index for direct IORING_OP_ACCEPT (returns slot >= 0 or -ENOMEM). */
int32_t  sg_file_alloc_slot(uint64_t ring);
void     sg_file_release_slot(uint64_t ring, uint32_t file_slot);
/* Return underlying OS fd for a registered slot (or -1 if direct/untracked). */
int32_t  sg_file_raw_fd(uint64_t ring, uint32_t file_slot);

/* ---- RX PBUF_RING accessors ---- */
int32_t  sg_rx_read(uint64_t ring, uint16_t rx_id, uint32_t offset, sg_sl_u8 dst);
void     sg_rx_recycle(uint64_t ring, uint16_t rx_id);
uint32_t sg_rx_buf_size(uint64_t ring);
/*
 * Parse Linux io_uring_recvmsg_out header + peer sockaddr + cmsg (PKTINFO, ECN, UDP_GRO)
 * inside rx_id[0..raw_len].
 *   out_peer_ip:  >= 16 bytes
 *   out_local_ip: >= 16 bytes
 *   out_fields:   >= 7 u32s:
 *     [0] peer_family (4/6)
 *     [1] peer_port (host order)
 *     [2] local_family (0/4/6)
 *     [3] ecn (0..3)
 *     [4] gro_size (0 or stride)
 *     [5] payload_offset (byte offset inside rx_id)
 *     [6] payload_len (payload byte count)
 */
bool     sg_rx_parse_dgram(uint64_t ring, uint16_t rx_id, uint32_t raw_len,
                           sg_sl_u8 out_peer_ip, sg_sl_u8 out_local_ip, sg_sl_u32 out_fields);

/* ---- Two-tier TX slab + scatter-gather + UDP msghdr staging ---- */
int32_t  sg_tx_alloc(uint64_t ring, bool large);
void     sg_tx_free(uint64_t ring, uint16_t tx_id);
uint32_t sg_tx_capacity(uint64_t ring, uint16_t tx_id);
int32_t  sg_tx_write(uint64_t ring, uint16_t tx_id, uint32_t offset, sg_csl_u8 src);
int32_t  sg_copy_rx_to_tx(uint64_t ring, uint16_t rx_id, uint32_t rx_off,
                          uint16_t tx_id, uint32_t tx_off, uint32_t len);
/*
 * Build scatter-gather iovec list (up to 8 entries) on tx_id's C descriptor.
 * Each iov entry references either a TX buffer (src_kind=0), RX buffer (src_kind=1), or DMA buffer (src_kind=2).
 */
int32_t  sg_tx_iov_reset(uint64_t ring, uint16_t tx_id);
int32_t  sg_tx_iov_push(uint64_t ring, uint16_t tx_id, uint8_t src_kind,
                        uint16_t buf_id, uint32_t offset, uint32_t len);
/*
 * Stage UDP destination/source address, ECN, and UDP_SEGMENT GSO size on tx_id's C msghdr.
 */
int32_t  sg_tx_set_dgram(uint64_t ring, uint16_t tx_id,
                         uint8_t dst_family, sg_csl_u8 dst_ip, uint16_t dst_port,
                         uint8_t src_family, sg_csl_u8 src_ip,
                         uint8_t ecn, uint16_t gso_size);

/* ---- 4 KiB-aligned DMA disk slab ---- */
int32_t  sg_dma_alloc(uint64_t ring);
void     sg_dma_free(uint64_t ring, uint16_t dma_id);
uint32_t sg_dma_capacity(uint64_t ring);
int32_t  sg_dma_read(uint64_t ring, uint16_t dma_id, uint32_t offset, sg_sl_u8 dst);
int32_t  sg_dma_write(uint64_t ring, uint16_t dma_id, uint32_t offset, sg_csl_u8 src);

/* ---- SQE submission (target_ring: SG_RING_MAIN / SG_RING_LATENCY / SG_RING_POLL) ---- */
int32_t  sg_submit_accept(uint64_t ring, uint32_t target_ring, int32_t listen_fd,
                          bool listen_fixed, bool multishot, uint64_t user_data);
int32_t  sg_submit_connect(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                           uint8_t family, sg_csl_u8 ip, uint16_t port, uint64_t user_data);
int32_t  sg_submit_recv(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                        bool multishot, uint64_t user_data);
int32_t  sg_submit_send(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                        uint16_t tx_id, uint32_t offset, uint32_t len, uint8_t flags,
                        uint64_t user_data);
int32_t  sg_submit_send_iov(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                            uint16_t tx_id, uint8_t flags, uint64_t user_data);
int32_t  sg_submit_recvmsg(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                           bool multishot, uint64_t user_data);
int32_t  sg_submit_sendmsg(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                           uint16_t tx_id, uint32_t len, uint8_t flags, uint64_t user_data);
/* Zero-copy file -> socket splice via reusable shard pipe (two linked SQEs: file->pipe + pipe->sock). */
int32_t  sg_submit_splice(uint64_t ring, uint32_t target_ring,
                          int32_t file_fd, bool file_fixed, uint64_t file_off,
                          int32_t sock_fd, bool sock_fixed, uint32_t len,
                          uint64_t mid_ud, uint64_t user_data);
/* Async disk ops (DMA slab). */
int32_t  sg_submit_disk_read(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                             uint16_t dma_id, uint64_t offset, uint32_t len, uint64_t user_data);
int32_t  sg_submit_disk_write(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                              uint16_t dma_id, uint64_t offset, uint32_t len, uint64_t user_data);
int32_t  sg_submit_fsync(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed,
                         bool datasync, uint64_t user_data);
/* Poll, cancel, close. */
int32_t  sg_submit_poll_add(uint64_t ring, uint32_t target_ring, int32_t fd,
                            uint32_t poll_mask, bool multishot, uint64_t user_data);
int32_t  sg_submit_cancel(uint64_t ring, uint32_t target_ring, uint64_t target_ud, uint64_t user_data);
int32_t  sg_submit_close(uint64_t ring, uint32_t target_ring, int32_t fd, bool is_fixed, uint64_t user_data);
/* Arm poll on latency_ring's own fd inside main_ring before parking (Glommio trick). */
int32_t  sg_arm_latency_poll(uint64_t ring, uint64_t user_data);

/* ---- Zero-syscall CQ check, reaping, and timed wait ---- */
/* 1-atomic-load check: does `target_ring` have ready CQEs? (Used by need_preempt on latency_ring.) */
bool     sg_ring_has_cqes(uint64_t ring, uint32_t target_ring);
/* Flush queued SQEs on `target_ring` without blocking. Returns submitted count or -errno. */
int32_t  sg_ring_submit(uint64_t ring, uint32_t target_ring);
/* Reap already-ready CQEs on `target_ring` without entering kernel. Returns count >= 0. */
int32_t  sg_ring_reap(uint64_t ring, uint32_t target_ring,
                      sg_sl_u64 out_ud, sg_sl_i32 out_res,
                      sg_sl_u32 out_flags, sg_sl_u16 out_bid);
/*
 * Submit queued SQEs on `target_ring` and wait for at least `min_complete` CQEs,
 * with optional relative timeout (`timeout_ns == 0` => wait forever; `> 0` => ext_arg timespec).
 * Reaps up to `out_ud.len` CQEs into the Goose slices. Returns count >= 0 or -errno (-ETIME on timeout).
 */
int32_t  sg_ring_submit_and_wait(uint64_t ring, uint32_t target_ring,
                                 uint32_t min_complete, uint64_t timeout_ns,
                                 sg_sl_u64 out_ud, sg_sl_i32 out_res,
                                 sg_sl_u32 out_flags, sg_sl_u16 out_bid);

/* Slab utilization stats (for memory_reclaimer & ShardMetrics). */
uint32_t sg_tx_small_in_use(uint64_t ring);
uint32_t sg_tx_large_in_use(uint64_t ring);
uint32_t sg_dma_in_use(uint64_t ring);

#endif /* SEAGULL_URING_H */
