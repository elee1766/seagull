// Async O_DIRECT DmaFile, coalescing DmaStreamWriter, aligned DmaStreamReader,
// zero-copy Goose to_bytes/from_bytes persistence, and dual-cost fair_queue scheduler.
namespace seagull_disk;
import std;
import seagull;
import disk.fair_queue;

const DMA_ALIGN: u32 = 4096;

checkfree fn dma_align_up(n: u64) -> u64 {
    return ((n + 4095) >> 12) << 12;
}

checkfree fn dma_align_down(n: u64) -> u64 {
    return (n >> 12) << 12;
}

checkfree fn dma_is_aligned(n: u64) -> bool {
    return (n & 4095) == 0;
}

// Opens a file with O_DIRECT (+ automatic buffered fallback for tmpfs/unsupported fs)
// when `direct` is true, and registers it into the shard's io_uring fixed file table
// when the reactor ring is active. Returns `(fd_or_slot, is_fixed)` or `(< 0, false)`.
fn dma_open(path: const u8[:], write: bool, create: bool, trunc: bool, direct: bool = true) -> i32, bool {
    var flags: u32 = seagull::OPEN_READ;
    if write  { flags |= seagull::OPEN_WRITE; }
    if create { flags |= seagull::OPEN_CREATE; }
    if trunc  { flags |= seagull::OPEN_TRUNC; }
    if direct { flags |= seagull::OPEN_DIRECT | seagull::OPEN_FALLBACK; }

    let raw_fd = seagull::file_open_raw(path, flags, 0);
    if raw_fd < 0 {
        return raw_fd, false;
    }

    if seagull::reactor.ring != 0 {
        let slot = seagull::file_register(seagull::reactor.ring, raw_fd);
        if slot >= 0 {
            return slot, true;
        }
    }
    return raw_fd, false;
}

// Unregisters a fixed file slot (if registered) and closes the underlying OS descriptor.
fn dma_close(fd: i32, is_fixed: bool) {
    if fd < 0 { return; }
    if is_fixed {
        if seagull::reactor.ring != 0 {
            let raw = seagull::file_raw_fd(seagull::reactor.ring, fd as u32);
            let _ = seagull::file_unregister(seagull::reactor.ring, fd as u32);
            if raw >= 0 {
                seagull::close_sync(raw);
            }
        }
    } else {
        seagull::close_sync(fd);
    }
}

// Returns the underlying OS file descriptor for metadata syscalls (fstat / ftruncate).
fn dma_raw_fd(fd: i32, is_fixed: bool) -> i32 {
    if fd < 0 { return -1; }
    if is_fixed {
        if seagull::reactor.ring == 0 { return -1; }
        return seagull::file_raw_fd(seagull::reactor.ring, fd as u32);
    }
    return fd;
}

fn dma_file_size(fd: i32, is_fixed: bool) -> i64 {
    let raw = dma_raw_fd(fd, is_fixed);
    if raw < 0 { return -1; }
    return seagull::file_size_raw(raw);
}

fn dma_file_truncate(fd: i32, is_fixed: bool, len: u64) -> i32 {
    let raw = dma_raw_fd(fd, is_fixed);
    if raw < 0 { return -1; }
    return seagull::file_truncate_raw(raw, len);
}

// ---- Core async DMA io_uring coroutines ----

coro fn dma_read_op(fd: i32, fixed: bool, dma_id: u16, offset: u64, len: u32,
                    io_class: u8) -> i64 resume seagull::Event {
    let ev = yield (seagull::Wait.DiskRead {
        fd:       fd,
        fixed:    fixed,
        dma_id:   dma_id,
        offset:   offset,
        len:      len,
        io_class: io_class,
    }) as (DiskDone, Err, Cancel, Closed);
    return match ev {
        DiskDone d => d.len,
        Err        => -1,
        Cancel     => -1,
        Closed     => -1,
    };
}

coro fn dma_write_op(fd: i32, fixed: bool, dma_id: u16, offset: u64, len: u32,
                     io_class: u8) -> i64 resume seagull::Event {
    let ev = yield (seagull::Wait.DiskWrite {
        fd:       fd,
        fixed:    fixed,
        dma_id:   dma_id,
        offset:   offset,
        len:      len,
        io_class: io_class,
    }) as (DiskDone, Err, Cancel, Closed);
    return match ev {
        DiskDone d => d.len,
        Err        => -1,
        Cancel     => -1,
        Closed     => -1,
    };
}

coro fn dma_read(fd: i32, fixed: bool, dma_id: u16, offset: u64, len: u32,
                 io_class: u8 = IO_CLASS_HOT_READ) -> u32, bool resume seagull::Event {
    let n = dma_read_op(fd, fixed, dma_id, offset, len, io_class);
    if n < 0 { return 0, false; }
    return n as u32, true;
}

coro fn dma_write(fd: i32, fixed: bool, dma_id: u16, offset: u64, len: u32,
                  io_class: u8 = IO_CLASS_FLUSH) -> u32, bool resume seagull::Event {
    let n = dma_write_op(fd, fixed, dma_id, offset, len, io_class);
    if n < 0 { return 0, false; }
    return n as u32, true;
}

coro fn dma_fsync(fd: i32, fixed: bool, datasync: bool = true,
                  io_class: u8 = IO_CLASS_FLUSH) -> bool resume seagull::Event {
    let ev = yield (seagull::Wait.DiskSync {
        fd:       fd,
        fixed:    fixed,
        datasync: datasync,
        io_class: io_class,
    }) as (DiskDone, Err, Cancel, Closed);
    return match ev {
        DiskDone => true,
        Err      => false,
        Cancel   => false,
        Closed   => false,
    };
}

// ---- Non-yielding zero-copy DMA arena helpers (kept off coroutine frames) ----

fn dma_copy_in(dma_id: u16, offset: u32, src: const u8[:]) -> bool {
    let buf = seagull::dma_slice(dma_id);
    let start = offset as i64;
    let end = start + src.len;
    if start < 0 || end > buf.len {
        return false;
    }
    buf[start..end].copy_from(src);
    return true;
}

fn dma_copy_out(dma_id: u16, offset: u32, dst: u8[:]) -> bool {
    let buf = seagull::dma_slice(dma_id);
    let start = offset as i64;
    let end = start + dst.len;
    if start < 0 || end > buf.len {
        return false;
    }
    dst.copy_from(buf[start..end]);
    return true;
}

fn dma_zero_range(ring: u64, dma_id: u16, start: u32, end: u32) -> bool {
    let _ = ring;
    let buf = seagull::dma_slice(dma_id);
    let s = start as i64;
    let e = end as i64;
    if s < 0 || e < s || e > buf.len {
        return false;
    }
    var pos = s;
    while pos < e {
        buf[pos] = 0;
        pos += 1;
    }
    return true;
}

fn dma_append_slice(ring: u64, dma_id: u16, dma_off: u32, len: u32, out: u8[>..]&) -> bool {
    let _ = ring;
    let buf = seagull::dma_slice(dma_id);
    let s = dma_off as i64;
    let e = s + len;
    if s < 0 || e > buf.len {
        return false;
    }
    out.append(buf[s..e]);
    return true;
}

fn dma_write_u64_le(ring: u64, dma_id: u16, offset: u32, val: u64) -> bool {
    let _ = ring;
    let buf = seagull::dma_slice(dma_id);
    let s = offset as i64;
    if s < 0 || s + 8 > buf.len {
        return false;
    }
    var v = val;
    for i in 8 {
        buf[s + i] = (v & 0xFF) as u8;
        v = v >> 8;
    }
    return true;
}

fn dma_read_u64_le(ring: u64, dma_id: u16, offset: u32) -> u64, bool {
    let _ = ring;
    let buf = seagull::dma_slice(dma_id);
    let s = offset as i64;
    if s < 0 || s + 8 > buf.len {
        return 0, false;
    }
    var val: u64 = 0;
    for i in 8 {
        val |= (buf[s + i] as u64) << ((i * 8) as u64);
    }
    return val, true;
}

// ---- Coalescing DmaStreamWriter ----

struct DmaWriter {
    fd:          i32,
    fixed:       bool,
    file_offset: u64,
    buf_pos:     u32,
    io_class:    u8,
}

fn dma_writer_init(fd: i32, fixed: bool, io_class: u8 = IO_CLASS_FLUSH) -> DmaWriter {
    return DmaWriter {
        fd:          fd,
        fixed:       fixed,
        file_offset: 0,
        buf_pos:     0,
        io_class:    io_class,
    };
}

// Coalesces arbitrary unaligned writes into 4 KiB-aligned O_DIRECT DMA blocks.
coro fn dma_writer_write(w: DmaWriter&, dma_id: u16, data: const u8[:]) -> bool resume seagull::Event {
    let ring = seagull::reactor.ring;
    if ring == 0 { return false; }
    let cap = seagull::dma_capacity(ring);
    if cap < DMA_ALIGN { return false; }

    var src_off: i64 = 0;
    while src_off < data.len {
        let avail = (cap - w.buf_pos) as i64;
        let rem = data.len - src_off;
        let chunk = if rem < avail { rem } else { avail };

        if !dma_copy_in(dma_id, w.buf_pos, data[src_off..src_off + chunk]) {
            return false;
        }
        w.buf_pos += chunk as u32;
        src_off += chunk;

        if w.buf_pos == cap {
            let wrote = dma_write_op(w.fd, w.fixed, dma_id, w.file_offset, cap, w.io_class);
            if wrote != cap {
                return false;
            }
            w.file_offset += cap;
            w.buf_pos = 0;
        }
    }
    return true;
}

// Flushes any buffered tail as a 4 KiB-aligned O_DIRECT block (zero-padding and
// trimming the logical EOF if the tail is unaligned), with optional fdatasync.
coro fn dma_writer_flush(w: DmaWriter&, dma_id: u16, sync: bool) -> bool resume seagull::Event {
    let ring = seagull::reactor.ring;
    if ring == 0 { return false; }

    if w.buf_pos > 0 {
        let aligned_len = dma_align_up(w.buf_pos) as u32;
        if aligned_len > w.buf_pos {
            if !dma_zero_range(ring, dma_id, w.buf_pos, aligned_len) {
                return false;
            }
        }
        let wrote = dma_write_op(w.fd, w.fixed, dma_id, w.file_offset, aligned_len, w.io_class);
        if wrote != aligned_len {
            return false;
        }

        let logical_end = w.file_offset + w.buf_pos;
        let aligned_end = w.file_offset + aligned_len;
        if w.buf_pos < aligned_len {
            let cur_sz = dma_file_size(w.fd, w.fixed);
            if cur_sz == aligned_end as i64 {
                let _ = dma_file_truncate(w.fd, w.fixed, logical_end);
            }
        }
        w.file_offset = aligned_end;
        w.buf_pos = 0;
    }

    if sync {
        if !dma_fsync(w.fd, w.fixed, true, w.io_class) {
            return false;
        }
    }
    return true;
}

// ---- Aligned DmaStreamReader ----

struct DmaReader {
    fd:          i32,
    fixed:       bool,
    file_offset: u64,
    file_len:    u64,
    buf_pos:     u32,
    buf_len:     u32,
    io_class:    u8,
}

fn dma_reader_init(fd: i32, fixed: bool, io_class: u8 = IO_CLASS_HOT_READ) -> DmaReader {
    let sz = dma_file_size(fd, fixed);
    let flen: u64 = if sz > 0 { sz as u64 } else { 0 };
    return DmaReader {
        fd:          fd,
        fixed:       fixed,
        file_offset: 0,
        file_len:    flen,
        buf_pos:     0,
        buf_len:     0,
        io_class:    io_class,
    };
}

// Reads up to `dst.len` bytes via 4 KiB-aligned O_DIRECT block fetches into `dma_id`.
// Returns `(bytes_read, ok)`; `bytes_read < dst.len` with `ok == true` indicates EOF.
coro fn dma_reader_read(r: DmaReader&, dma_id: u16, dst: u8[:]) -> u32, bool resume seagull::Event {
    let ring = seagull::reactor.ring;
    if ring == 0 { return 0, false; }
    let cap = seagull::dma_capacity(ring);
    if cap < DMA_ALIGN { return 0, false; }
    if dst.len == 0 { return 0, true; }

    var total: i64 = 0;
    while total < dst.len {
        if r.buf_pos < r.buf_len {
            let avail = (r.buf_len - r.buf_pos) as i64;
            let want = dst.len - total;
            let take_n = if want < avail { want } else { avail };

            if !dma_copy_out(dma_id, r.buf_pos, dst[total..total + take_n]) {
                return total as u32, false;
            }
            r.buf_pos += take_n as u32;
            total += take_n;
            continue;
        }

        if r.file_offset >= r.file_len {
            break;
        }

        let rem_file = r.file_len - r.file_offset;
        var to_read: u32 = cap;
        if rem_file < cap {
            let aligned_rem = dma_align_up(rem_file) as u32;
            to_read = if aligned_rem < cap { aligned_rem } else { cap };
        }

        let got_i64 = dma_read_op(r.fd, r.fixed, dma_id, r.file_offset, to_read, r.io_class);
        if got_i64 < 0 {
            return total as u32, false;
        }
        if got_i64 == 0 {
            break;
        }
        let got = got_i64 as u32;

        let valid: u32 = if got > rem_file { rem_file as u32 } else { got };
        r.file_offset += got;
        r.buf_pos = 0;
        r.buf_len = valid;
    }

    return total as u32, true;
}

// ---- Zero-copy Goose persistence helpers (`to_bytes` / `from_bytes`) ----

// Writes an 8-byte little-endian length prefix followed by `payload`, padded to
// 4 KiB-aligned O_DIRECT blocks via a shard DMA slab buffer.
// `offset` must be 4 KiB-aligned.
coro fn dma_write_bytes(fd: i32, fixed: bool, offset: u64, payload: const u8[:]) -> bool resume seagull::Event {
    let ring = seagull::reactor.ring;
    if ring == 0 || !dma_is_aligned(offset) { return false; }
    let cap = seagull::dma_capacity(ring);
    if cap < DMA_ALIGN { return false; }

    let raw_id = seagull::dma_alloc(ring);
    if raw_id < 0 { return false; }
    let dma_id = raw_id as u16;

    if !dma_write_u64_le(ring, dma_id, 0, payload.len as u64) {
        seagull::dma_free(ring, dma_id);
        return false;
    }

    var file_off = offset;
    var buf_pos: u32 = 8;
    var src_off: i64 = 0;

    while src_off < payload.len {
        let avail = (cap - buf_pos) as i64;
        let rem = payload.len - src_off;
        let chunk = if rem < avail { rem } else { avail };

        if !dma_copy_in(dma_id, buf_pos, payload[src_off..src_off + chunk]) {
            seagull::dma_free(ring, dma_id);
            return false;
        }
        buf_pos += chunk as u32;
        src_off += chunk;

        if buf_pos == cap {
            let wrote = dma_write_op(fd, fixed, dma_id, file_off, cap, IO_CLASS_FLUSH);
            if wrote != cap {
                seagull::dma_free(ring, dma_id);
                return false;
            }
            file_off += cap;
            buf_pos = 0;
        }
    }

    if buf_pos > 0 {
        let aligned_len = dma_align_up(buf_pos) as u32;
        if aligned_len > buf_pos {
            if !dma_zero_range(ring, dma_id, buf_pos, aligned_len) {
                seagull::dma_free(ring, dma_id);
                return false;
            }
        }
        let wrote = dma_write_op(fd, fixed, dma_id, file_off, aligned_len, IO_CLASS_FLUSH);
        if wrote != aligned_len {
            seagull::dma_free(ring, dma_id);
            return false;
        }
    }

    seagull::dma_free(ring, dma_id);
    return true;
}

// Reads back a length-prefixed payload written by `dma_write_bytes` at 4 KiB-aligned
// `offset` and appends it to `out`, ready for `from_bytes<T>(out[..])`.
coro fn dma_read_bytes(fd: i32, fixed: bool, offset: u64, out: u8[>..]&) -> bool resume seagull::Event {
    let ring = seagull::reactor.ring;
    if ring == 0 || !dma_is_aligned(offset) { return false; }
    let cap = seagull::dma_capacity(ring);
    if cap < DMA_ALIGN { return false; }

    let raw_id = seagull::dma_alloc(ring);
    if raw_id < 0 { return false; }
    let dma_id = raw_id as u16;

    // Fetch first 4 KiB block containing the 8-byte length prefix + initial payload bytes.
    let got0_i64 = dma_read_op(fd, fixed, dma_id, offset, DMA_ALIGN, IO_CLASS_HOT_READ);
    if got0_i64 < 8 {
        seagull::dma_free(ring, dma_id);
        return false;
    }
    let got0 = got0_i64 as u32;

    let payload_len, hok = dma_read_u64_le(ring, dma_id, 0);
    if !hok {
        seagull::dma_free(ring, dma_id);
        return false;
    }

    let fsz = dma_file_size(fd, fixed);
    if fsz >= 0 && offset + 8 + payload_len > (fsz as u64) {
        seagull::dma_free(ring, dma_id);
        return false;
    }

    var remaining = payload_len;
    let first_avail: u64 = got0 - 8;
    let first_take = if remaining < first_avail { remaining as u32 } else { first_avail as u32 };
    if first_take > 0 {
        if !dma_append_slice(ring, dma_id, 8, first_take, out) {
            seagull::dma_free(ring, dma_id);
            return false;
        }
        remaining -= first_take;
    }

    var file_off = offset + DMA_ALIGN;
    while remaining > 0 {
        var to_read: u32 = cap;
        if remaining < cap {
            let aligned_rem = dma_align_up(remaining) as u32;
            to_read = if aligned_rem < cap { aligned_rem } else { cap };
        }
        let got_i64 = dma_read_op(fd, fixed, dma_id, file_off, to_read, IO_CLASS_HOT_READ);
        if got_i64 <= 0 {
            seagull::dma_free(ring, dma_id);
            return false;
        }
        let got = got_i64 as u32;
        let take_n: u32 = if got < remaining { got } else { remaining as u32 };
        if !dma_append_slice(ring, dma_id, 0, take_n, out) {
            seagull::dma_free(ring, dma_id);
            return false;
        }
        remaining -= take_n;
        file_off += got;
    }

    seagull::dma_free(ring, dma_id);
    return true;
}
