// L4 UDP / QUIC-ready datagram transport package over seagull core.
// Provides dual-stack IPv4/IPv6 RECVMSG (PBUF_RING + io_uring_recvmsg_out)
// with DgramMeta (peer, PKTINFO local IP, ECN, UDP_GRO), SENDMSG/SENDMSG_ZC
// with UDP_SEGMENT GSO bursts, SO_REUSEPORT, SO_ATTACH_REUSEPORT_CBPF CID
// shard steering, and pure sans-I/O UDP GRO segment iteration helpers.
namespace seagull_udp;
import std;
import seagull;

const DEFAULT_MTU: u16 = 1200;

// Bind a non-blocking UDP socket (IPv4 or IPv6 dual-stack).
// When `quic_opts` is true, enables PKTINFO, ECN (RECVTOS/RECVTCLASS),
// PMTUDISC_PROBE (DF), and UDP_GRO.
fn udp_bind(addr: seagull::Addr, reuseport: bool = true, quic_opts: bool = true) -> i32 {
    return seagull::udp_bind(addr, reuseport, quic_opts);
}

// Attach a SO_ATTACH_REUSEPORT_CBPF filter steering QUIC short-header packets
// by `payload[cid_byte_offset] % shard_count` (long-header packets use RXHASH).
fn udp_attach_cid_filter(fd: i32, shard_count: u32, cid_byte_offset: u32) -> i32 {
    return seagull::udp_attach_cid_filter(fd, shard_count, cid_byte_offset);
}

// Receive one UDP datagram (or UDP_GRO coalesced batch) into the shard's PBUF_RING.
// On success returns `(rx_id, true)` with `meta` populated; the caller must read
// payload bytes via `seagull::rx_read` and release the buffer with `seagull::rx_recycle`.
coro fn recv_dgram(fd: i32, fixed: bool, timeout_ms: u32, meta: seagull::DgramMeta&) -> u16, bool resume seagull::Event {
    var rx_id: u16 = 0;
    var ok = false;
    match yield (seagull::Wait.RecvMsg { fd: fd, fixed: fixed, timeout_ms: timeout_ms }) as (Received, TimedOut, Closed, Err, Cancel) {
        Received r => {
            if seagull::rx_parse_dgram(seagull::reactor.ring, r.rx_id, r.len, meta) {
                rx_id = r.rx_id;
                ok = true;
            } else {
                seagull::rx_recycle(seagull::reactor.ring, r.rx_id);
                seagull::shard_metrics.rx_recycled += 1;
            }
        },
        TimedOut => {},
        Closed   => {},
        Err      => {},
        Cancel   => {},
    }
    return rx_id, ok;
}

// Stage per-datagram metadata (dst, optional PKTINFO src, ECN, UDP_SEGMENT GSO stride)
// onto `tx_id` and submit an async SENDMSG / SENDMSG_ZC operation.
coro fn send_dgram(fd: i32, fixed: bool, tx_id: u16, len: u32, dst: seagull::Addr, src: seagull::OptIp, ecn: u8, gso_size: u16, flags: u8, timeout_ms: u32) -> bool resume seagull::Event {
    let rc = seagull::tx_set_dgram(seagull::reactor.ring, tx_id, dst, src, ecn, gso_size);
    if rc < 0 {
        return false;
    }
    return match yield (seagull::Wait.SendMsg { fd: fd, fixed: fixed, tx_id: tx_id, len: len, flags: flags, timeout_ms: timeout_ms }) as (Sent, TimedOut, Closed, Err, Cancel) {
        Sent s   => s.len == len,
        TimedOut => false,
        Closed   => false,
        Err      => false,
        Cancel   => false,
    };
}

inline fn udp_tx_copy(tx_id: u16, data: const u8[:]) -> bool {
    let dst = seagull::tx_slice(tx_id);
    if data.len > dst.len {
        return false;
    }
    dst[..data.len].copy_from(data);
    return true;
}

// Convenience helper: allocate a small (<= 4096 B) or large (> 4096 B) TX slab
// buffer, copy `data` directly into Goose-owned `tx_slice`, send via `send_dgram`,
// and free the TX buffer.
coro fn send_dgram_bytes(fd: i32, fixed: bool, data: const u8[:], dst: seagull::Addr, src: seagull::OptIp, ecn: u8, gso_size: u16, flags: u8, timeout_ms: u32) -> bool resume seagull::Event {
    let dlen = data.len as u32;
    let large = data.len > 4096;
    let raw_id = seagull::tx_alloc(seagull::reactor.ring, large);
    if raw_id < 0 {
        seagull::shard_metrics.tx_alloc_fails += 1;
        return false;
    }
    let tx_id = raw_id as u16;
    if !udp_tx_copy(tx_id, data) {
        seagull::tx_free(seagull::reactor.ring, tx_id);
        return false;
    }
    let ok = send_dgram(fd, fixed, tx_id, dlen, dst, src, ecn, gso_size, flags, timeout_ms);
    seagull::tx_free(seagull::reactor.ring, tx_id);
    return ok;
}

// Zero-copy slice of the entire datagram payload (or GRO coalesced batch) in `rx_id`.
// Valid until `seagull::rx_recycle(seagull::reactor.ring, rx_id)` is called.
fn dgram_payload_slice(rx_id: u16, meta: const seagull::DgramMeta&) -> const u8[:] {
    return seagull::rx_slice(rx_id, meta.payload_offset, meta.payload_len);
}

// Zero-copy slice of GRO segment `seg_idx` directly inside `rx_id` (no memcpy).
fn dgram_segment_slice(rx_id: u16, meta: const seagull::DgramMeta&, seg_idx: u32) -> const u8[:] {
    let off, slen = dgram_gro_segment(meta, seg_idx);
    return seagull::rx_slice(rx_id, off, slen);
}

// ---- Pure sans-I/O UDP GRO segment iteration helpers ----

// Returns the number of datagram segments contained in `meta`.
// Returns 1 when `gro_size == 0` (single datagram), else `ceil(payload_len / gro_size)`.
fn dgram_gro_count(meta: const seagull::DgramMeta&) -> u32 {
    if meta.gro_size == 0 {
        return 1;
    }
    let gs = meta.gro_size as u32;
    if meta.payload_len == 0 {
        return 0;
    }
    return (meta.payload_len + gs - 1) / gs;
}

// Returns `(byte_offset_in_rx_buf, seg_len)` for GRO segment `seg_idx`.
// Out-of-range segment indices return `(payload_offset + payload_len, 0)`.
fn dgram_gro_segment(meta: const seagull::DgramMeta&, seg_idx: u32) -> u32, u32 {
    if meta.gro_size == 0 {
        if seg_idx == 0 {
            return meta.payload_offset, meta.payload_len;
        }
        return meta.payload_offset + meta.payload_len, 0;
    }
    let gs = meta.gro_size as u32;
    let rel_off64 = (seg_idx as u64) * gs;
    if rel_off64 >= meta.payload_len {
        return meta.payload_offset + meta.payload_len, 0;
    }
    let rel_off = rel_off64 as u32;
    let rem = meta.payload_len - rel_off;
    let seg_len = if rem < gs { rem } else { gs };
    return meta.payload_offset + rel_off, seg_len;
}
