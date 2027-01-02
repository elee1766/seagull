// L4 TCP transport package over seagull core (`io_uring` streams, scatter-gather,
// zero-copy splice, outbound connect, and buffered framing).
namespace seagull_tcp;
import std;
import seagull;
import tcp.stream;

const DEFAULT_BACKLOG:  i32 = 4096;
const SPLICE_CHUNK_MAX: u32 = 65536;

const IOV_SRC_TX:  u8 = 0;
const IOV_SRC_RX:  u8 = 1;
const IOV_SRC_DMA: u8 = 2;

// Opens a dual-stack IPv4/IPv6 TCP listening socket with SO_REUSEADDR,
// optional SO_REUSEPORT, TCP_NODELAY, and optional TCP_FASTOPEN.
fn tcp_listen(
    addr: seagull::Addr,
    backlog: i32 = DEFAULT_BACKLOG,
    reuseport: bool = true,
    fastopen: bool = false,
) -> i32 {
    return seagull::tcp_listen(addr, backlog, reuseport, fastopen);
}

// Submits an async accept SQE on RING_MAIN with OP_ACCEPT user_data.
fn tcp_arm_accept(
    listen_fd: i32,
    listen_fixed: bool = false,
    multishot: bool = false,
) -> i32 {
    let ud = seagull::pack_ud(0, seagull::OP_ACCEPT, 0);
    let rc = seagull::submit_accept(
        seagull::reactor.ring,
        seagull::RING_MAIN,
        listen_fd,
        listen_fixed,
        multishot,
        ud,
    );
    if rc >= 0 {
        seagull::shard_metrics.sqes_submitted += 1;
    }
    return rc;
}

// Opens a non-blocking TCP socket and asynchronously connects to `addr`.
// Returns `(fd, true)` on success; closes the socket and returns `(-1, false)`
// on error, timeout, or cancel.
coro fn tcp_connect(
    addr: seagull::Addr,
    timeout_ms: u32,
) -> i32, bool resume seagull::Event {
    let fd = seagull::tcp_socket_raw(seagull::addr_family(addr));
    if fd < 0 {
        return -1, false;
    }
    let ev = yield (seagull::Wait.Connect {
        fd: fd,
        fixed: false,
        addr: addr,
        timeout_ms: timeout_ms,
    }) as (Connected, TimedOut, Closed, Err, Cancel);
    match ev {
        Connected => { return fd, true; },
        TimedOut => {
            seagull::close_sync(fd);
            return -1, false;
        },
        Closed => {
            seagull::close_sync(fd);
            return -1, false;
        },
        Err => {
            seagull::close_sync(fd);
            return -1, false;
        },
        Cancel => {
            seagull::close_sync(fd);
            return -1, false;
        },
    }
    return -1, false;
}

// Receives one kernel-provided PBUF_RING chunk on `c`.
// Returns `(rx_id, len, true)` when `len > 0` (caller must recycle `rx_id`),
// or `(0, 0, false)` on EOF, timeout, closed, cancel, or error.
coro fn recv_chunk(
    c: seagull::Conn&,
    timeout_ms: u32,
) -> u16, u32, bool resume seagull::Event {
    let ev = yield (seagull::Wait.Recv {
        fd: c.fd,
        fixed: c.fixed,
        timeout_ms: timeout_ms,
    }) as (Received, TimedOut, Closed, Err, Cancel);
    match ev {
        Received r => {
            if r.len == 0 {
                return 0, 0, false;
            }
            return r.rx_id, r.len, true;
        },
        TimedOut => { return 0, 0, false; },
        Closed   => { return 0, 0, false; },
        Err      => { return 0, 0, false; },
        Cancel   => { return 0, 0, false; },
    }
    return 0, 0, false;
}

// Loops `Wait.Send` on short writes until all `len` bytes of `tx_id` are sent.
coro fn send_all(
    c: seagull::Conn&,
    tx_id: u16,
    len: u32,
    flags: u8,
    timeout_ms: u32,
) -> bool resume seagull::Event {
    var sent: u32 = 0;
    while sent < len {
        let rem = len - sent;
        let ev = yield (seagull::Wait.Send {
            fd: c.fd,
            fixed: c.fixed,
            tx_id: tx_id,
            offset: sent,
            len: rem,
            flags: flags,
            timeout_ms: timeout_ms,
        }) as (Sent, TimedOut, Closed, Err, Cancel);
        match ev {
            Sent s => {
                if s.len == 0 {
                    return false;
                }
                sent += s.len;
            },
            TimedOut => { return false; },
            Closed   => { return false; },
            Err      => { return false; },
            Cancel   => { return false; },
        }
    }
    return true;
}

// Helper: allocate a TX slab id from the preferred tier, falling back to
// the other tier if exhausted. Returns -1 if both tiers are exhausted.
fn tx_alloc_best(ring: u64, want_large: bool) -> i32 {
    let id = seagull::tx_alloc(ring, want_large);
    if id >= 0 {
        return id;
    }
    return seagull::tx_alloc(ring, !want_large);
}

// Non-yielding zero-copy fill into Goose-owned TX slab `tx_id` (kept off coro frames).
inline fn tx_copy_chunk(tx_id: u16, src: const u8[:]) -> bool {
    let dst = seagull::tx_slice(tx_id);
    if src.len > dst.len {
        return false;
    }
    dst[..src.len].copy_from(src);
    return true;
}

// Allocates a small or large TX slab buffer, parks its id on `c.tx_held`
// (so cancellation/release always frees it cleanly), writes `data` directly
// into the Goose-owned TX arena via `tx_slice` (no C FFI copy), sends via
// `send_all`, and releases the TX slot on completion.
coro fn send_bytes(
    c: seagull::Conn&,
    data: const u8[:],
    flags: u8,
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let total = data.len;
    if total == 0 {
        return true;
    }

    let raw_id = tx_alloc_best(c.ring, total > 4096);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return false;
    }
    let tx_id = raw_id as u16;
    let cap = seagull::tx_capacity(c.ring, tx_id);
    if cap <= 0 {
        seagull::tx_free(c.ring, tx_id);
        return false;
    }
    seagull::conn_park_tx(c, tx_id);

    var off: i64 = 0;
    while off < total {
        let rem = total - off;
        let chunk = if rem < cap { rem } else { cap };
        if !tx_copy_chunk(tx_id, data[off..off + chunk]) {
            seagull::conn_clear_tx(c);
            return false;
        }
        let chunk_flags: u8 = if off + chunk < total {
            flags | seagull::SEND_F_MORE
        } else {
            flags
        };
        let ok = send_all(c, tx_id, chunk as u32, chunk_flags, timeout_ms);
        if !ok {
            seagull::conn_clear_tx(c);
            return false;
        }
        off += chunk;
    }

    seagull::conn_clear_tx(c);
    return true;
}

// Submits a scatter-gather `Wait.SendIov` staged on `tx_id` via `tx_iov_reset`
// and `tx_iov_push`. Returns `(bytes_sent, true)` on success.
coro fn send_iov(
    c: seagull::Conn&,
    tx_id: u16,
    flags: u8,
    timeout_ms: u32,
) -> u32, bool resume seagull::Event {
    let ev = yield (seagull::Wait.SendIov {
        fd: c.fd,
        fixed: c.fixed,
        tx_id: tx_id,
        flags: flags,
        timeout_ms: timeout_ms,
    }) as (Sent, TimedOut, Closed, Err, Cancel);
    match ev {
        Sent s   => { return s.len, true; },
        TimedOut => { return 0, false; },
        Closed   => { return 0, false; },
        Err      => { return 0, false; },
        Cancel   => { return 0, false; },
    }
    return 0, false;
}

// Zero-copy splices `total_len` bytes from `file_fd` at `offset` straight into
// socket `c` via `IORING_OP_SPLICE` in chunks up to 64 KiB.
coro fn send_file_splice(
    c: seagull::Conn&,
    file_fd: i32,
    file_fixed: bool,
    offset: u64,
    total_len: u64,
    timeout_ms: u32,
) -> bool resume seagull::Event {
    var cur_off: u64 = offset;
    var rem: u64 = total_len;
    while rem > 0 {
        let chunk: u32 = if rem > SPLICE_CHUNK_MAX {
            SPLICE_CHUNK_MAX
        } else {
            rem as u32
        };
        let ev = yield (seagull::Wait.Splice {
            file_fd: file_fd,
            file_fixed: file_fixed,
            file_off: cur_off,
            sock_fd: c.fd,
            sock_fixed: c.fixed,
            len: chunk,
            timeout_ms: timeout_ms,
        }) as (Sent, TimedOut, Closed, Err, Cancel);
        match ev {
            Sent s => {
                if s.len == 0 {
                    return false;
                }
                let moved = s.len as u64;
                cur_off += moved;
                if moved >= rem {
                    rem = 0;
                } else {
                    rem -= moved;
                }
            },
            TimedOut => { return false; },
            Closed   => { return false; },
            Err      => { return false; },
            Cancel   => { return false; },
        }
    }
    return true;
}
