// Sans-I/O + coroutine buffered stream framing over PBUF_RING + Conn.residual
// (slice_pool<u8>, 0 bytes when idle).
namespace seagull_tcp;
import std;
import seagull;

// ---- Pure sans-I/O helpers ----

// Encodes a signed 32-bit integer as standard 1..5 byte LEB128 VarInt
// (Minecraft wire format, unsigned two's-complement 7-bit groups).
fn encode_varint(val: i32, out: u8[>..]&) {
    var u: u32 = val as u32;
    loop {
        if (u & 0xFFFFFF80) == 0 {
            out.push(u as u8);
            return;
        }
        out.push(((u & 0x7F) | 0x80) as u8);
        u = u >> 7;
    }
}

// Pure sans-I/O decoder for a 1..5 byte LEB128 signed 32-bit VarInt.
fn decode_varint(buf: const u8[:], pos: i64&) -> i32, bool {
    if pos < 0 || pos >= buf.len {
        return 0, false;
    }
    let start = pos;
    var acc: u32 = 0;
    var shift: u32 = 0;
    while pos < buf.len {
        let b = buf[pos];
        pos += 1;
        acc |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            return acc as i32, true;
        }
        shift += 7;
        if shift >= 35 {
            pos = start;
            return 0, false;
        }
    }
    pos = start;
    return 0, false;
}

// Searches `haystack` for the first occurrence of `needle`, returning its byte
// offset or -1 if not found.
fn find_bytes(haystack: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 {
        return 0;
    }
    if needle.len > haystack.len {
        return -1;
    }
    let last = haystack.len - needle.len;
    let first = needle[0];
    var i: i64 = 0;
    while i <= last {
        if haystack[i] == first {
            var matched = true;
            var j: i64 = 1;
            while j < needle.len {
                if haystack[i + j] != needle[j] {
                    matched = false;
                    break;
                }
                j += 1;
            }
            if matched {
                return i;
            }
        }
        i += 1;
    }
    return -1;
}

// Internal helper: copy excess bytes directly from zero-copy RX slice into c's residual slab.
fn stash_rx_residual(c: seagull::Conn&, rx_id: u16, rx_off: u32, excess: i64) {
    if excess <= 0 {
        return;
    }
    let tail = seagull::rx_slice(rx_id, rx_off, excess as u32);
    if tail.len > 0 {
        seagull::conn_set_residual(c, tail);
    }
}

// Non-yielding zero-copy helpers reading directly from Goose-owned RX arena / residual slab.
inline fn rx_copy_out(rx_id: u16, rx_off: u32, dst: u8[:]) -> bool {
    let src = seagull::rx_slice(rx_id, rx_off, dst.len as u32);
    if src.len < dst.len {
        return false;
    }
    dst.copy_from(src);
    return true;
}

inline fn rx_first_byte(rx_id: u16) -> u8, bool {
    let src = seagull::rx_slice(rx_id, 0, 1);
    if src.len < 1 {
        return 0, false;
    }
    return src[0], true;
}

inline fn drain_residual_exact(c: seagull::Conn&, dst: u8[:]) -> i64 {
    let res = seagull::conn_residual(c);
    if res.len == 0 {
        return 0;
    }
    if res.len >= dst.len {
        dst.copy_from(res[..dst.len]);
        seagull::conn_consume_residual(c, dst.len);
        return dst.len;
    }
    let n = res.len;
    dst[..n].copy_from(res);
    seagull::conn_clear_residual(c);
    return n;
}

// Returns `(len, status)`: status 1 = found delim in residual, 0 = copied partial residual, -1 = exceeded limit.
inline fn drain_residual_until(c: seagull::Conn&, delim: const u8[:], out_buf: u8[:], limit: i64) -> i64, i32 {
    let res = seagull::conn_residual(c);
    if res.len == 0 {
        return 0, 0;
    }
    let rlen = res.len;
    let scan_len = if rlen < limit { rlen } else { limit };
    let pos = find_bytes(res[..scan_len], delim);
    if pos >= 0 {
        let msg_len = pos + delim.len;
        out_buf[..msg_len].copy_from(res[..msg_len]);
        seagull::conn_consume_residual(c, msg_len);
        return msg_len, 1;
    }
    if rlen >= limit {
        return 0, -1;
    }
    out_buf[..rlen].copy_from(res);
    seagull::conn_clear_residual(c);
    return rlen, 0;
}

inline fn pop_residual_byte(c: seagull::Conn&) -> u8, bool {
    let res = seagull::conn_residual(c);
    if res.len == 0 {
        return 0, false;
    }
    let b = res[0];
    seagull::conn_consume_residual(c, 1);
    return b, true;
}

// ---- Coroutine buffered framing over zero-copy PBUF_RING + flat residual slab ----

// Reads exactly `dst.len` bytes into `dst`, draining residual first and
// looping `Wait.Recv` over zero-copy `rx_slice`. Any excess bytes from the final
// chunk are saved in residual and `rx_id` is recycled immediately.
coro fn recv_exact(
    c: seagull::Conn&,
    dst: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let need = dst.len;
    if need == 0 {
        return true;
    }

    var filled: i64 = drain_residual_exact(c, dst);
    if filled >= need {
        return true;
    }

    while filled < need {
        let ev = yield (seagull::Wait.Recv {
            fd: c.fd,
            fixed: c.fixed,
            timeout_ms: timeout_ms,
        }) as (Received, TimedOut, Closed, Err, Cancel);

        var rx_id: u16 = 0;
        var avail: i64 = 0;
        match ev {
            Received r => {
                if r.len == 0 {
                    return false;
                }
                rx_id = r.rx_id;
                avail = r.len;
            },
            TimedOut => { return false; },
            Closed   => { return false; },
            Err      => { return false; },
            Cancel   => { return false; },
        }

        let want = need - filled;
        let take_n = if avail < want { avail } else { want };
        if !rx_copy_out(rx_id, 0, dst[filled..filled + take_n]) {
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            return false;
        }
        filled += take_n;

        if avail > take_n {
            stash_rx_residual(c, rx_id, take_n as u32, avail - take_n);
        }
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
    }

    return true;
}

// Reads bytes until `delim` is found (up to `min(max_len, out_buf.len)` bytes),
// copying the message including `delim` into `out_buf`, saving any trailing tail
// bytes into residual, and returning `(msg_len, true)`.
coro fn recv_until(
    c: seagull::Conn&,
    delim: const u8[:],
    out_buf: u8[:],
    max_len: i64,
    timeout_ms: u32,
) -> i64, bool resume seagull::Event {
    if delim.len == 0 {
        return 0, true;
    }
    let limit = if max_len < out_buf.len { max_len } else { out_buf.len };
    if max_len <= 0 || limit < delim.len {
        return 0, false;
    }

    let r_n, r_st = drain_residual_until(c, delim, out_buf, limit);
    if r_st == 1 {
        return r_n, true;
    }
    if r_st < 0 {
        return 0, false;
    }
    var filled: i64 = r_n;

    loop {
        if filled >= limit {
            return 0, false;
        }
        let ev = yield (seagull::Wait.Recv {
            fd: c.fd,
            fixed: c.fixed,
            timeout_ms: timeout_ms,
        }) as (Received, TimedOut, Closed, Err, Cancel);

        var rx_id: u16 = 0;
        var avail: i64 = 0;
        match ev {
            Received r => {
                if r.len == 0 {
                    return 0, false;
                }
                rx_id = r.rx_id;
                avail = r.len;
            },
            TimedOut => { return 0, false; },
            Closed   => { return 0, false; },
            Err      => { return 0, false; },
            Cancel   => { return 0, false; },
        }

        let space = limit - filled;
        let copy_n = if avail < space { avail } else { space };
        if !rx_copy_out(rx_id, 0, out_buf[filled..filled + copy_n]) {
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            return 0, false;
        }

        let prev_filled = filled;
        filled += copy_n;

        let search_start = if prev_filled >= delim.len - 1 {
            prev_filled - (delim.len - 1)
        } else {
            0
        };
        let rel = find_bytes(out_buf[search_start..filled], delim);
        if rel >= 0 {
            let match_end = search_start + rel + delim.len;
            let used_from_rx = match_end - prev_filled;
            if used_from_rx < avail {
                stash_rx_residual(c, rx_id, used_from_rx as u32, avail - used_from_rx);
            }
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            return match_end, true;
        }

        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        if filled >= limit {
            return 0, false;
        }
    }
}

// Reads a single byte from residual or zero-copy `rx_slice`, preserving any extra
// bytes in residual.
coro fn recv_byte(
    c: seagull::Conn&,
    timeout_ms: u32,
) -> u8, bool resume seagull::Event {
    let rb, rok = pop_residual_byte(c);
    if rok {
        return rb, true;
    }

    let ev = yield (seagull::Wait.Recv {
        fd: c.fd,
        fixed: c.fixed,
        timeout_ms: timeout_ms,
    }) as (Received, TimedOut, Closed, Err, Cancel);

    var rx_id: u16 = 0;
    var avail: i64 = 0;
    match ev {
        Received r => {
            if r.len == 0 {
                return 0, false;
            }
            rx_id = r.rx_id;
            avail = r.len;
        },
        TimedOut => { return 0, false; },
        Closed   => { return 0, false; },
        Err      => { return 0, false; },
        Cancel   => { return 0, false; },
    }

    let b, ok = rx_first_byte(rx_id);
    if !ok {
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        return 0, false;
    }
    if avail > 1 {
        stash_rx_residual(c, rx_id, 1, avail - 1);
    }
    seagull::rx_recycle(c.ring, rx_id);
    seagull::shard_metrics.rx_recycled += 1;
    return b, true;
}

// Reads a standard 1..5 byte LEB128 signed 32-bit VarInt (Minecraft wire format)
// using residual and zero-copy `rx_slice`, preserving all trailing bytes cleanly.
coro fn recv_varint(
    c: seagull::Conn&,
    timeout_ms: u32,
) -> i32, bool resume seagull::Event {
    var acc: u32 = 0;
    var shift: u32 = 0;
    loop {
        var b: u8 = 0;
        let rb, rok = pop_residual_byte(c);
        if rok {
            b = rb;
        } else {
            let ev = yield (seagull::Wait.Recv {
                fd: c.fd,
                fixed: c.fixed,
                timeout_ms: timeout_ms,
            }) as (Received, TimedOut, Closed, Err, Cancel);

            var rx_id: u16 = 0;
            var avail: i64 = 0;
            match ev {
                Received r => {
                    if r.len == 0 {
                        return 0, false;
                    }
                    rx_id = r.rx_id;
                    avail = r.len;
                },
                TimedOut => { return 0, false; },
                Closed   => { return 0, false; },
                Err      => { return 0, false; },
                Cancel   => { return 0, false; },
            }

            let fb, fok = rx_first_byte(rx_id);
            if !fok {
                seagull::rx_recycle(c.ring, rx_id);
                seagull::shard_metrics.rx_recycled += 1;
                return 0, false;
            }
            b = fb;
            if avail > 1 {
                stash_rx_residual(c, rx_id, 1, avail - 1);
            }
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
        }

        acc |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            return acc as i32, true;
        }
        shift += 7;
        if shift >= 35 {
            return 0, false;
        }
    }
}
