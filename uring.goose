// Low-level extern fn bindings to packages/seagull/src/sg_*.c.
namespace seagull;

// ---- Shared constants (mirroring include/sg_types.h) ----
const AF_NONE: u8 = 0;
const AF_V4:   u8 = 4;
const AF_V6:   u8 = 6;

const CQE_F_BUFFER: u32 = 1;
const CQE_F_MORE:   u32 = 2;
const CQE_F_NOTIF:  u32 = 8;

const SEND_F_ZC:   u8 = 1;
const SEND_F_MORE: u8 = 2;

const RING_MAIN:    u32 = 0;
const RING_LATENCY: u32 = 1;
const RING_POLL:    u32 = 2;

const PLACE_UNBOUND:    u32 = 0;
const PLACE_FIXED:      u32 = 1;
const PLACE_MAX_SPREAD: u32 = 2;
const PLACE_MAX_PACK:   u32 = 3;

const BACKEND_AUTO:      u32 = 0;
const BACKEND_IO_URING:  u32 = 1;
const BACKEND_LINUX_AIO: u32 = 2;
const BACKEND_EPOLL:     u32 = 3;

const OPEN_READ:     u32 = 1;
const OPEN_WRITE:    u32 = 2;
const OPEN_CREATE:   u32 = 4;
const OPEN_TRUNC:    u32 = 8;
const OPEN_DIRECT:   u32 = 16;
const OPEN_FALLBACK: u32 = 32;

const POLLIN:  u32 = 1;
const POLLOUT: u32 = 4;

// ---- sg_sys.h ----
extern fn now_ns() -> u64 = "sg_now_ns";
extern fn cpu_count() -> i32 = "sg_cpu_count";
extern fn resolve_placement(policy: u32, shard_count: u32, out_cpus: i32[:]) -> i32 = "sg_resolve_placement";
extern fn pin_thread(cpu_id: i32) -> i32 = "sg_pin_thread";
extern fn block_shutdown_signals() -> i32 = "sg_block_shutdown_signals";
extern fn signalfd_create() -> i32 = "sg_signalfd_create";
extern fn signalfd_drain(sfd: i32) -> i32 = "sg_signalfd_drain";

extern fn file_open_raw(path: const u8[:], flags_mask: u32, mode: u32) -> i32 = "sg_file_open";
extern fn file_size_raw(fd: i32) -> i64 = "sg_file_size";
extern fn file_truncate_raw(fd: i32, len: u64) -> i32 = "sg_file_truncate";
extern fn file_unlink_raw(path: const u8[:]) -> i32 = "sg_file_unlink";

extern fn stall_create(num_shards: u32, threshold_ms: u32, capture_backtrace: bool) -> u64 = "sg_stall_create";
extern fn stall_destroy(detector: u64) = "sg_stall_destroy";
extern fn stall_register_shard(detector: u64, shard_id: u32) = "sg_stall_register_shard";
extern fn stall_enter_turn(detector: u64, shard_id: u32, ts_ns: u64, active_group: u32, active_slot: u32) = "sg_stall_enter_turn";
extern fn stall_leave_turn(detector: u64, shard_id: u32) = "sg_stall_leave_turn";
extern fn stall_count(detector: u64, shard_id: u32) -> u32 = "sg_stall_count";

// ---- sg_smp.h ----
extern fn smp_create(num_shards: u32, ring_bytes: u32) -> u64 = "sg_smp_create";
extern fn smp_destroy(mesh: u64) = "sg_smp_destroy";
extern fn smp_eventfd(mesh: u64, shard_id: u32) -> i32 = "sg_smp_eventfd";
extern fn smp_drain_eventfd(mesh: u64, shard_id: u32) -> i32 = "sg_smp_drain_eventfd";
extern fn smp_push_raw(mesh: u64, src_shard: u32, dst_shard: u32, payload: const u8[:], wake_now: bool) -> i32 = "sg_smp_push";
extern fn smp_wake(mesh: u64, dst_shard: u32) -> i32 = "sg_smp_wake";
extern fn smp_prepare_sleep(mesh: u64, shard_id: u32) -> bool = "sg_smp_prepare_sleep";
extern fn smp_mark_awake(mesh: u64, shard_id: u32) = "sg_smp_mark_awake";
extern fn smp_has_pending(mesh: u64, dst_shard: u32) -> bool = "sg_smp_has_pending";
extern fn smp_pop_from_raw(mesh: u64, src_shard: u32, dst_shard: u32, dst_buf: u8[:]) -> i32 = "sg_smp_pop_from";
extern fn alien_push_raw(mesh: u64, dst_shard: u32, payload: const u8[:]) -> i32 = "sg_alien_push";
extern fn alien_pop_raw(mesh: u64, dst_shard: u32, dst_buf: u8[:]) -> i32 = "sg_alien_pop";
extern fn smp_wakes_issued(mesh: u64, shard_id: u32) -> u64 = "sg_smp_wakes_issued";
extern fn smp_wakes_avoided(mesh: u64, shard_id: u32) -> u64 = "sg_smp_wakes_avoided";

// ---- sg_net.h ----
extern fn tcp_listen_raw(family: u8, ip: const u8[:], port: u16, backlog: i32, reuseport: bool, fastopen: bool) -> i32 = "sg_tcp_listen";
extern fn tcp_socket_raw(family: u8) -> i32 = "sg_tcp_socket";
extern fn tcp_configure_accepted(fd: i32) -> i32 = "sg_tcp_configure_accepted";
extern fn udp_bind_raw(family: u8, ip: const u8[:], port: u16, reuseport: bool, quic_opts: bool) -> i32 = "sg_udp_bind";
extern fn udp_attach_cid_filter(fd: i32, shard_count: u32, cid_byte_offset: u32) -> i32 = "sg_udp_attach_cid_filter";
extern fn sock_local_port(fd: i32) -> i32 = "sg_sock_local_port";
extern fn sock_peer_addr_raw(fd: i32, out_ip: u8[:], out_port: u16[:]) -> i32 = "sg_sock_peer_addr";
extern fn close_sync(fd: i32) = "sg_close_sync";

// ---- sg_uring.h ----
extern fn align_offset_4k(buf: u8[:]) -> u32 = "sg_align_offset_4k";
extern fn ring_create_backend_external(backend: u32,
                                       sq_entries: u32,
                                       rx_backing: u8[:], rx_count: u32, rx_size: u32,
                                       tx_small_backing: u8[:], tx_small_count: u32, tx_small_size: u32,
                                       tx_large_backing: u8[:], tx_large_count: u32, tx_large_size: u32,
                                       dma_backing: u8[:], dma_count: u32, dma_size: u32,
                                       fixed_files_cap: u32,
                                       enable_latency_ring: bool,
                                       enable_poll_ring: bool) -> u64 = "sg_ring_create_backend_external";
extern fn ring_create_external(sq_entries: u32,
                               rx_backing: u8[:], rx_count: u32, rx_size: u32,
                               tx_small_backing: u8[:], tx_small_count: u32, tx_small_size: u32,
                               tx_large_backing: u8[:], tx_large_count: u32, tx_large_size: u32,
                               dma_backing: u8[:], dma_count: u32, dma_size: u32,
                               fixed_files_cap: u32,
                               enable_latency_ring: bool,
                               enable_poll_ring: bool) -> u64 = "sg_ring_create_external";
extern fn ring_create(sq_entries: u32, rx_count: u32, rx_size: u32,
                      tx_small_count: u32, tx_small_size: u32,
                      tx_large_count: u32, tx_large_size: u32,
                      dma_count: u32, dma_size: u32,
                      fixed_files_cap: u32,
                      enable_latency_ring: bool,
                      enable_poll_ring: bool) -> u64 = "sg_ring_create";
extern fn ring_create_backend(backend: u32,
                              sq_entries: u32, rx_count: u32, rx_size: u32,
                              tx_small_count: u32, tx_small_size: u32,
                              tx_large_count: u32, tx_large_size: u32,
                              dma_count: u32, dma_size: u32,
                              fixed_files_cap: u32,
                              enable_latency_ring: bool,
                              enable_poll_ring: bool) -> u64 = "sg_ring_create_backend";
extern fn ring_backend(ring: u64) -> u32 = "sg_ring_backend";
extern fn ring_destroy(ring: u64) = "sg_ring_destroy";
extern fn ring_register_napi(ring: u64, busy_poll_to_us: u32, prefer_busy_poll: bool) -> i32 = "sg_ring_register_napi";

extern fn file_register(ring: u64, fd: i32) -> i32 = "sg_file_register";
extern fn file_unregister(ring: u64, file_slot: u32) -> i32 = "sg_file_unregister";
extern fn file_alloc_slot(ring: u64) -> i32 = "sg_file_alloc_slot";
extern fn file_release_slot(ring: u64, file_slot: u32) = "sg_file_release_slot";
extern fn file_raw_fd(ring: u64, file_slot: u32) -> i32 = "sg_file_raw_fd";

extern fn rx_read(ring: u64, rx_id: u16, offset: u32, dst: u8[:]) -> i32 = "sg_rx_read";
extern fn rx_recycle(ring: u64, rx_id: u16) = "sg_rx_recycle";
extern fn rx_buf_size(ring: u64) -> u32 = "sg_rx_buf_size";
extern fn rx_parse_dgram_raw(ring: u64, rx_id: u16, raw_len: u32,
                             out_peer_ip: u8[:], out_local_ip: u8[:], out_fields: u32[:]) -> bool = "sg_rx_parse_dgram";

extern fn tx_alloc(ring: u64, large: bool) -> i32 = "sg_tx_alloc";
extern fn tx_free(ring: u64, tx_id: u16) = "sg_tx_free";
extern fn tx_capacity(ring: u64, tx_id: u16) -> u32 = "sg_tx_capacity";
extern fn tx_write(ring: u64, tx_id: u16, offset: u32, src: const u8[:]) -> i32 = "sg_tx_write";
extern fn copy_rx_to_tx(ring: u64, rx_id: u16, rx_off: u32, tx_id: u16, tx_off: u32, len: u32) -> i32 = "sg_copy_rx_to_tx";
extern fn tx_iov_reset(ring: u64, tx_id: u16) -> i32 = "sg_tx_iov_reset";
extern fn tx_iov_push(ring: u64, tx_id: u16, src_kind: u8, buf_id: u16, offset: u32, len: u32) -> i32 = "sg_tx_iov_push";
extern fn tx_set_dgram_raw(ring: u64, tx_id: u16,
                           dst_family: u8, dst_ip: const u8[:], dst_port: u16,
                           src_family: u8, src_ip: const u8[:],
                           ecn: u8, gso_size: u16) -> i32 = "sg_tx_set_dgram";

extern fn dma_alloc(ring: u64) -> i32 = "sg_dma_alloc";
extern fn dma_free(ring: u64, dma_id: u16) = "sg_dma_free";
extern fn dma_capacity(ring: u64) -> u32 = "sg_dma_capacity";
extern fn dma_read(ring: u64, dma_id: u16, offset: u32, dst: u8[:]) -> i32 = "sg_dma_read";
extern fn dma_write(ring: u64, dma_id: u16, offset: u32, src: const u8[:]) -> i32 = "sg_dma_write";

extern fn submit_accept(ring: u64, target_ring: u32, listen_fd: i32, listen_fixed: bool, multishot: bool, user_data: u64) -> i32 = "sg_submit_accept";
extern fn submit_connect_raw(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, family: u8, ip: const u8[:], port: u16, user_data: u64) -> i32 = "sg_submit_connect";
extern fn submit_recv(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, multishot: bool, user_data: u64) -> i32 = "sg_submit_recv";
extern fn submit_send(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, tx_id: u16, offset: u32, len: u32, flags: u8, user_data: u64) -> i32 = "sg_submit_send";
extern fn submit_send_iov(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, tx_id: u16, flags: u8, user_data: u64) -> i32 = "sg_submit_send_iov";
extern fn submit_recvmsg(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, multishot: bool, user_data: u64) -> i32 = "sg_submit_recvmsg";
extern fn submit_sendmsg(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, tx_id: u16, len: u32, flags: u8, user_data: u64) -> i32 = "sg_submit_sendmsg";
extern fn submit_splice(ring: u64, target_ring: u32, file_fd: i32, file_fixed: bool, file_off: u64, sock_fd: i32, sock_fixed: bool, len: u32, mid_ud: u64, user_data: u64) -> i32 = "sg_submit_splice";
extern fn submit_disk_read(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, dma_id: u16, offset: u64, len: u32, user_data: u64) -> i32 = "sg_submit_disk_read";
extern fn submit_disk_write(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, dma_id: u16, offset: u64, len: u32, user_data: u64) -> i32 = "sg_submit_disk_write";
extern fn submit_fsync(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, datasync: bool, user_data: u64) -> i32 = "sg_submit_fsync";
extern fn submit_poll_add(ring: u64, target_ring: u32, fd: i32, poll_mask: u32, multishot: bool, user_data: u64) -> i32 = "sg_submit_poll_add";
extern fn submit_cancel(ring: u64, target_ring: u32, target_ud: u64, user_data: u64) -> i32 = "sg_submit_cancel";
extern fn submit_close(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, user_data: u64) -> i32 = "sg_submit_close";
extern fn arm_latency_poll(ring: u64, user_data: u64) -> i32 = "sg_arm_latency_poll";

extern fn ring_has_cqes(ring: u64, target_ring: u32) -> bool = "sg_ring_has_cqes";
extern fn ring_submit(ring: u64, target_ring: u32) -> i32 = "sg_ring_submit";
extern fn ring_reap(ring: u64, target_ring: u32, out_ud: u64[:], out_res: i32[:], out_flags: u32[:], out_bid: u16[:]) -> i32 = "sg_ring_reap";
extern fn ring_submit_and_wait(ring: u64, target_ring: u32, min_complete: u32, timeout_ns: u64, out_ud: u64[:], out_res: i32[:], out_flags: u32[:], out_bid: u16[:]) -> i32 = "sg_ring_submit_and_wait";

extern fn tx_small_in_use(ring: u64) -> u32 = "sg_tx_small_in_use";
extern fn tx_large_in_use(ring: u64) -> u32 = "sg_tx_large_in_use";
extern fn dma_in_use(ring: u64) -> u32 = "sg_dma_in_use";
