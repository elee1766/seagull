// Sans-I/O + coroutine buffered stream framing over PBUF_RING + Conn.residual
// (slice_pool<u8>, 0 bytes when idle).
namespace seagull_tcp;
import std;
import seagull from "../seagull";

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

// Internal helper: copy excess bytes from an RX PBUF_RING buffer into c.residual.
fn stash_rx_residual(c: seagull::Conn&, rx_id: u16, rx_off: u32, excess: i64) {
    if excess <= 0 {
        return;
    }
    var tail: u8[>..] = [];
    push_n(tail, 0 as u8, excess);
    let got = seagull::rx_read(c.ring, rx_id, rx_off, tail[..]);
    if got > 0 {
        seagull::conn_set_residual(c, tail[..got]);
    }
}

// Internal helper: shift c.residual forward by `consumed` bytes without aliasing
// the backing slice_pool across reallocation.
fn consume_residual(c: seagull::Conn&, consumed: i64) {
    let rlen = c.residual.len;
    if consumed >= rlen {
        seagull::conn_clear_residual(c);
        return;
    }
    var tail: u8[>..] = [];
    tail.append(c.residual[consumed..rlen]);
    seagull::conn_set_residual(c, tail[..]);
}

// ---- Coroutine buffered framing over PBUF_RING + Conn.residual ----

// Reads exactly `dst.len` bytes into `dst`, draining `c.residual` first and
// looping `Wait.Recv` over `PBUF_RING`. Any excess bytes from the final chunk
// are saved in `c.residual` and `rx_id` is recycled immediately.
coro fn recv_exact(
    c: seagull::Conn&<u32 in seagull::conns.items>,
    dst: u8[:],
    timeout_ms: u32,
) -> bool resume seagull::Event {
    let need = dst.len;
    if need == 0 {
        return true;
    }

    var filled: i64 = 0;
    if c.residual.len > 0 {
        let rlen = c.residual.len;
        if rlen >= need {
            for i in need {
                dst[i] = c.residual[i];
            }
            consume_residual(c, need);
            return true;
        }
        for i in rlen {
            dst[i] = c.residual[i];
        }
        filled = rlen;
        seagull::conn_clear_residual(c);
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
        let got = seagull::rx_read(c.ring, rx_id, 0, dst[filled..filled + take_n]);
        if got < take_n {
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
// bytes into `c.residual`, and returning `(msg_len, true)`.
coro fn recv_until(
    c: seagull::Conn&<u32 in seagull::conns.items>,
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

    var filled: i64 = 0;
    if c.residual.len > 0 {
        let rlen = c.residual.len;
        let scan_len = if rlen < limit { rlen } else { limit };
        let pos = find_bytes(c.residual[..scan_len], delim);
        if pos >= 0 {
            let msg_len = pos + delim.len;
            for i in msg_len {
                out_buf[i] = c.residual[i];
            }
            consume_residual(c, msg_len);
            return msg_len, true;
        }
        if rlen >= limit {
            return 0, false;
        }
        for i in rlen {
            out_buf[i] = c.residual[i];
        }
        filled = rlen;
        seagull::conn_clear_residual(c);
    }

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
        let got = seagull::rx_read(c.ring, rx_id, 0, out_buf[filled..filled + copy_n]);
        if got < copy_n {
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

// Reads a single byte from `c.residual` or `PBUF_RING`, preserving any extra
// bytes in `c.residual`.
coro fn recv_byte(
    c: seagull::Conn&<u32 in seagull::conns.items>,
    timeout_ms: u32,
) -> u8, bool resume seagull::Event {
    if c.residual.len > 0 {
        let b = c.residual[0];
        consume_residual(c, 1);
        return b, true;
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

    var one: u8[1] = [0];
    let got = seagull::rx_read(c.ring, rx_id, 0, one[..]);
    if got < 1 {
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        return 0, false;
    }
    if avail > 1 {
        stash_rx_residual(c, rx_id, 1, avail - 1);
    }
    seagull::rx_recycle(c.ring, rx_id);
    seagull::shard_metrics.rx_recycled += 1;
    return one[0], true;
}

// Reads a standard 1..5 byte LEB128 signed 32-bit VarInt (Minecraft wire format)
// using `c.residual` and `PBUF_RING`, preserving all trailing bytes cleanly.
coro fn recv_varint(
    c: seagull::Conn&<u32 in seagull::conns.items>,
    timeout_ms: u32,
) -> i32, bool resume seagull::Event {
    var acc: u32 = 0;
    var shift: u32 = 0;
    loop {
        var b: u8 = 0;
        if c.residual.len > 0 {
            b = c.residual[0];
            consume_residual(c, 1);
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

            var one: u8[1] = [0];
            let got = seagull::rx_read(c.ring, rx_id, 0, one[..]);
            if got < 1 {
                seagull::rx_recycle(c.ring, rx_id);
                seagull::shard_metrics.rx_recycled += 1;
                return 0, false;
            }
            b = one[0];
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
