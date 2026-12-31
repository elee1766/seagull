// Core shared types, protocol enums, linear handle wrappers, and user_data encoding.
namespace seagull;
import std;
import slot_pool;
import uring;

const VERSION_MAJOR: u16 = 0;
const VERSION_MINOR: u16 = 1;
const VERSION_PATCH: u16 = 0;

// ---- Unified IPv4 / IPv6 Addresses ----
// Fixed mode (`Addr`):      19 bytes (usable in structs, slot_pools, Wait)
// Variable mode (`Addr..`):  7 bytes for V4, 19 bytes for V6 (SMP messages, logs)
enum Addr {
    V4 { ip: u8[4],  port: u16 },
    V6 { ip: u8[16], port: u16 },
}

// Optional IP without port (PKTINFO local override):
// Variable mode (`OptIp..`): 1 byte for None, 5 for V4, 17 for V6
enum OptIp {
    None,
    V4 { ip: u8[4] },
    V6 { ip: u8[16] },
}

fn addr_v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> Addr {
    return Addr.V4 { ip: [a, b, c, d], port: port };
}

fn addr_loopback_v4(port: u16) -> Addr {
    return Addr.V4 { ip: [127, 0, 0, 1], port: port };
}

fn addr_any_v4(port: u16) -> Addr {
    return Addr.V4 { ip: [0, 0, 0, 0], port: port };
}

fn addr_any_v6(port: u16) -> Addr {
    return Addr.V6 { ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], port: port };
}

fn addr_port(a: Addr) -> u16 {
    return match a {
        V4 v => v.port,
        V6 v => v.port,
    };
}

fn addr_family(a: Addr) -> u8 {
    return match a {
        V4 => AF_V4,
        V6 => AF_V6,
    };
}

// ---- Per-datagram metadata (QUIC-ready, parsed from io_uring_recvmsg_out) ----
struct DgramMeta {
    peer:           Addr,
    local_ip:       OptIp,
    ecn:            u8,     // 0=NotECT, 1=ECT1, 2=ECT0, 3=CE
    gro_size:       u16,    // 0=single datagram; >0=UDP_GRO segment stride
    payload_offset: u32,
    payload_len:    u32,
}

// ---- Scheduling & Topology enums ----
enum Latency {
    NotImportant,
    Matters { budget_us: u32 },
}

enum PollPolicy {
    Sleep,
    Adaptive { spin_budget_us: u32 },
    BusyPoll,
}

enum Placement {
    Unbound,
    Fixed     { cpus: i32[] },
    MaxSpread { count: u16 },
    MaxPack   { count: u16 },
}

enum ShardRole {
    Symmetric,
    NetIo,
    Compute,
}

// Reactor I/O backend (Seastar-style: Auto = io_uring -> linux-aio -> epoll,
// or override at runtime via `SEAGULL_BACKEND=io_uring|linux-aio|epoll|auto`).
enum ReactorBackend {
    Auto,
    IoUring,
    LinuxAio,
    Epoll,
}

inline fn backend_to_u32(b: ReactorBackend) -> u32 {
    return match b {
        Auto     => BACKEND_AUTO,
        IoUring  => BACKEND_IO_URING,
        LinuxAio => BACKEND_LINUX_AIO,
        Epoll    => BACKEND_EPOLL,
    };
}

inline fn u32_to_backend(code: u32) -> ReactorBackend {
    if code == BACKEND_IO_URING  { return ReactorBackend.IoUring; }
    if code == BACKEND_LINUX_AIO { return ReactorBackend.LinuxAio; }
    if code == BACKEND_EPOLL     { return ReactorBackend.Epoll; }
    return ReactorBackend.Auto;
}

// ---- Coroutine <-> Reactor Protocol (Fixed-mode, compact <= 24 B / <= 12 B) ----
enum Wait {
    // TCP stream
    Recv      { fd: i32, fixed: bool, timeout_ms: u32 },
    Send      { fd: i32, fixed: bool, tx_id: u16, offset: u32, len: u32, flags: u8, timeout_ms: u32 },
    SendIov   { fd: i32, fixed: bool, tx_id: u16, flags: u8, timeout_ms: u32 },
    Splice    { file_fd: i32, file_fixed: bool, file_off: u64, sock_fd: i32, sock_fixed: bool, len: u32, timeout_ms: u32 },
    Connect   { fd: i32, fixed: bool, addr: Addr, timeout_ms: u32 },
    // UDP / QUIC datagram (dst/src/ecn/gso staged via tx_set_dgram)
    RecvMsg   { fd: i32, fixed: bool, timeout_ms: u32 },
    SendMsg   { fd: i32, fixed: bool, tx_id: u16, len: u32, flags: u8, timeout_ms: u32 },
    // Async Disk I/O (io_class: 0=HotRead, 1=Flush, 2=Compact)
    DiskRead  { fd: i32, fixed: bool, dma_id: u16, offset: u64, len: u32, io_class: u8 },
    DiskWrite { fd: i32, fixed: bool, dma_id: u16, offset: u64, len: u32, io_class: u8 },
    DiskSync  { fd: i32, fixed: bool, datasync: bool, io_class: u8 },
    // Timers & cooperative concurrency
    Sleep     { ms: u32 },
    WaitSem   { sem_id: u32, units: u32, timeout_ms: u32 },
    WaitGate  { gate_id: u32 },
    WaitChan  { chan_id: u32, timeout_ms: u32 },
    Yield,
}

enum Event {
    Started,
    Received  { rx_id: u16, len: u32 },
    Sent      { len: u32 },
    Connected,
    DiskDone  { len: u32 },
    Acquired,
    TimedOut,
    Closed,
    Err       { code: i32 },
    Cancel,
}

// ---- 64-bit user_data packing: [gen: u32][kind: u8][slot: u24] ----
const OP_NONE:        u8 = 0;
const OP_ACCEPT:      u8 = 1;
const OP_CONNECT:     u8 = 2;
const OP_RECV:        u8 = 3;
const OP_SEND:        u8 = 4;
const OP_SEND_IOV:    u8 = 5;
const OP_RECVMSG:     u8 = 6;
const OP_SENDMSG:     u8 = 7;
const OP_SPLICE_MID:  u8 = 8;
const OP_SPLICE_DONE: u8 = 9;
const OP_DISK_READ:   u8 = 10;
const OP_DISK_WRITE:  u8 = 11;
const OP_DISK_SYNC:   u8 = 12;
const OP_CANCEL:      u8 = 13;
const OP_CLOSE:       u8 = 14;
const OP_WAKE:        u8 = 15;
const OP_SIGNAL:      u8 = 16;
const OP_LATENCY_FD:  u8 = 17;

inline fn pack_ud(gen: u32, kind: u8, slot: u32) -> u64 {
    return ((gen as u64) << 32) | ((kind as u64) << 24) | (slot & 0x00FFFFFF);
}

inline fn ud_gen(ud: u64) -> u32 {
    return (ud >> 32) as u32;
}

inline fn ud_kind(ud: u64) -> u8 {
    return ((ud >> 24) & 0xFF) as u8;
}

inline fn ud_slot(ud: u64) -> u32 {
    return (ud & 0x00FFFFFF) as u32;
}

// ---- Linear resource handles via slot_pool (compile-time zero-leak guarantee) ----
// Follows Goose's Design A pattern (coro_task_table.goose): handles are 4-byte
// base-relative linear references parked in Conn and statically emptied on release.
struct RxBuf  { id: u16, len: u32 }
struct TxBuf  { id: u16 }
struct DmaBuf { id: u16 }

var rx_handles:  slot_pool<RxBuf>  = slot_pool<RxBuf>  { .. };
var tx_handles:  slot_pool<TxBuf>  = slot_pool<TxBuf>  { .. };
var dma_handles: slot_pool<DmaBuf> = slot_pool<DmaBuf> { .. };

type RxHandle  = linear RxBuf&<u32 in rx_handles.items>;
type TxHandle  = linear TxBuf&<u32 in tx_handles.items>;
type DmaHandle = linear DmaBuf&<u32 in dma_handles.items>;

fn rx_buf_take(id: u16, len: u32) -> linear RxBuf& {
    return rx_handles.take(RxBuf { id: id, len: len });
}

fn rx_buf_release(ring: u64, h: linear RxBuf&) {
    let id = h.id;
    rx_handles.release(h);
    rx_recycle(ring, id);
}

fn tx_buf_take(ring: u64, large: bool) -> linear TxBuf? {
    let id = tx_alloc(ring, large);
    if id < 0 { return null; }
    return tx_handles.take(TxBuf { id: id as u16 });
}

fn tx_buf_release(ring: u64, h: linear TxBuf&) {
    let id = h.id;
    tx_handles.release(h);
    tx_free(ring, id);
}

fn dma_buf_take(ring: u64) -> linear DmaBuf? {
    let id = dma_alloc(ring);
    if id < 0 { return null; }
    return dma_handles.take(DmaBuf { id: id as u16 });
}

fn dma_buf_release(ring: u64, h: linear DmaBuf&) {
    let id = h.id;
    dma_handles.release(h);
    dma_free(ring, id);
}

// ---- Ergonomic Addr/OptIp -> raw C slice adapters ----
fn tcp_listen(addr: Addr, backlog: i32, reuseport: bool, fastopen: bool) -> i32 {
    return match addr {
        V4 v => tcp_listen_raw(AF_V4, v.ip[..], v.port, backlog, reuseport, fastopen),
        V6 v => tcp_listen_raw(AF_V6, v.ip[..], v.port, backlog, reuseport, fastopen),
    };
}

fn udp_bind(addr: Addr, reuseport: bool, quic_opts: bool) -> i32 {
    return match addr {
        V4 v => udp_bind_raw(AF_V4, v.ip[..], v.port, reuseport, quic_opts),
        V6 v => udp_bind_raw(AF_V6, v.ip[..], v.port, reuseport, quic_opts),
    };
}

fn submit_connect(ring: u64, target_ring: u32, fd: i32, is_fixed: bool, addr: Addr, user_data: u64) -> i32 {
    return match addr {
        V4 v => submit_connect_raw(ring, target_ring, fd, is_fixed, AF_V4, v.ip[..], v.port, user_data),
        V6 v => submit_connect_raw(ring, target_ring, fd, is_fixed, AF_V6, v.ip[..], v.port, user_data),
    };
}

fn tx_set_dgram(ring: u64, tx_id: u16, dst: Addr, src: OptIp, ecn: u8, gso_size: u16) -> i32 {
    var empty: u8[4] = [0, 0, 0, 0];
    var sf: u8 = AF_NONE;
    var sip: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    match src {
        None => {},
        V4 s => {
            sf = AF_V4;
            for i in 4 { sip[i] = s.ip[i]; }
        },
        V6 s => {
            sf = AF_V6;
            for i in 16 { sip[i] = s.ip[i]; }
        },
    }
    match dst {
        V4 d => {
            if sf == AF_NONE {
                return tx_set_dgram_raw(ring, tx_id, AF_V4, d.ip[..], d.port, AF_NONE, empty[..], ecn, gso_size);
            } else if sf == AF_V4 {
                return tx_set_dgram_raw(ring, tx_id, AF_V4, d.ip[..], d.port, AF_V4, sip[..4], ecn, gso_size);
            } else {
                return tx_set_dgram_raw(ring, tx_id, AF_V4, d.ip[..], d.port, AF_V6, sip[..], ecn, gso_size);
            }
        },
        V6 d => {
            if sf == AF_NONE {
                return tx_set_dgram_raw(ring, tx_id, AF_V6, d.ip[..], d.port, AF_NONE, empty[..], ecn, gso_size);
            } else if sf == AF_V4 {
                return tx_set_dgram_raw(ring, tx_id, AF_V6, d.ip[..], d.port, AF_V4, sip[..4], ecn, gso_size);
            } else {
                return tx_set_dgram_raw(ring, tx_id, AF_V6, d.ip[..], d.port, AF_V6, sip[..], ecn, gso_size);
            }
        },
    }
}

fn rx_parse_dgram(ring: u64, rx_id: u16, raw_len: u32, meta: DgramMeta&) -> bool {
    var peer_ip: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var local_ip: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var fields: u32[7] = [0, 0, 0, 0, 0, 0, 0];
    if !rx_parse_dgram_raw(ring, rx_id, raw_len, peer_ip[..], local_ip[..], fields[..]) {
        return false;
    }
    let pf = fields[0] as u8;
    let pport = fields[1] as u16;
    if pf == AF_V4 {
        meta.peer = Addr.V4 { ip: [peer_ip[0], peer_ip[1], peer_ip[2], peer_ip[3]], port: pport };
    } else {
        meta.peer = Addr.V6 { ip: peer_ip, port: pport };
    }
    let lf = fields[2] as u8;
    if lf == AF_V4 {
        meta.local_ip = OptIp.V4 { ip: [local_ip[0], local_ip[1], local_ip[2], local_ip[3]] };
    } else if lf == AF_V6 {
        meta.local_ip = OptIp.V6 { ip: local_ip };
    } else {
        meta.local_ip = OptIp.None;
    }
    meta.ecn = fields[3] as u8;
    meta.gro_size = fields[4] as u16;
    meta.payload_offset = fields[5];
    meta.payload_len = fields[6];
    return true;
}
