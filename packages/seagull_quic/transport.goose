// L4 QUIC endpoint, connection state, packet send/receive, and UDP_SEGMENT GSO
// burst transport layered on seagull core, seagull_udp, wire, and recovery.
namespace seagull_quic;
import std;
import seagull     from "../seagull";
import seagull_udp from "../seagull_udp";
import wire;
import recovery;

const QUIC_DEFAULT_PN_LEN: u8  = 4;
const QUIC_MAX_UDP_GSO:    i64 = 65507;

// ---- QUIC Endpoint (bound UDP socket with optional BPF CID shard steering) ----

struct QuicEndpoint {
    fd:         i32,
    fixed:      bool,
    shard_id:   u8,
    cid_offset: u8,
    local_port: u16,
}

fn quic_endpoint_empty(shard_id: u8, cid_offset: u8) -> QuicEndpoint {
    return QuicEndpoint {
        fd:         -1,
        fixed:      false,
        shard_id:   shard_id,
        cid_offset: cid_offset,
        local_port: 0,
    };
}

// Binds a QUIC-ready UDP socket (PKTINFO, ECN, IP_PMTUDISC_PROBE, UDP_GRO) and,
// when `shard_count > 1`, attaches SO_ATTACH_REUSEPORT_CBPF steering on the
// 1-RTT short-header DCID byte at UDP payload offset `1 + cid_offset`.
fn quic_bind(
    addr:        seagull::Addr,
    shard_id:    u8,
    shard_count: u32,
    cid_offset:  u8 = 1,
    reuseport:   bool = true,
) -> QuicEndpoint, bool {
    let fd = seagull_udp::udp_bind(addr, reuseport, true);
    if fd < 0 {
        return quic_endpoint_empty(shard_id, cid_offset), false;
    }

    if shard_count > 1 {
        let bpf_rc = seagull_udp::udp_attach_cid_filter(fd, shard_count, (cid_offset as u32) + 1);
        if bpf_rc < 0 {
            seagull::close_sync(fd);
            return quic_endpoint_empty(shard_id, cid_offset), false;
        }
    }

    let port_i = seagull::sock_local_port(fd);
    if port_i < 0 {
        seagull::close_sync(fd);
        return quic_endpoint_empty(shard_id, cid_offset), false;
    }

    return QuicEndpoint {
        fd:         fd,
        fixed:      false,
        shard_id:   shard_id,
        cid_offset: cid_offset,
        local_port: port_i as u16,
    }, true;
}

fn quic_close(ep: QuicEndpoint&) {
    if ep.fd >= 0 {
        seagull::close_sync(ep.fd);
        ep.fd = -1;
    }
}

// ---- QUIC Connection State ----

struct QuicConnState {
    local_cid:      ConnId,
    remote_cid:     ConnId,
    peer:           seagull::Addr,
    next_pn:        u64,
    largest_rx_pn:  u64,
    handshake_done: bool,
    rtt:            RttState,
    cc:             CongestionState,
    ect0_rx:        u64,
    ect1_rx:        u64,
    ce_rx:          u64,
}

// Initializes a QUIC connection with a shard-steered local CID, RTT estimator,
// and NewReno congestion controller.
fn quic_conn_init(
    shard_id:   u8,
    cid_offset: u8,
    token:      u64,
    peer:       seagull::Addr,
) -> QuicConnState {
    return QuicConnState {
        local_cid:      cid_make_sharded(shard_id, cid_offset, token),
        remote_cid:     cid_empty(),
        peer:           peer,
        next_pn:        0,
        largest_rx_pn:  0,
        handshake_done: false,
        rtt:            rtt_init(),
        cc:             cc_init(),
        ect0_rx:        0,
        ect1_rx:        0,
        ce_rx:          0,
    };
}

// Increments the received ECN codepoint counter matching `DgramMeta.ecn`
// (0=NotECT, 1=ECT1, 2=ECT0, 3=CE).
fn quic_record_ecn(conn: QuicConnState&, ecn: u8) {
    if ecn == 2 {
        conn.ect0_rx += 1;
    } else if ecn == 1 {
        conn.ect1_rx += 1;
    } else if ecn == 3 {
        conn.ce_rx += 1;
    }
}

// ---- Packet Encoding ----

// Encodes either a Long (`Initial`) or Short (`OneRtt`) QUIC packet header with
// `conn.remote_cid` and `conn.next_pn`, followed by `frames`. On success,
// increments `conn.next_pn`, records in-flight bytes via `on_packet_sent`, and
// returns `(pn, true)`.
fn quic_encode_packet(
    conn:    QuicConnState&,
    is_long: bool,
    frames:  const QuicFrame..[>..]&,
    out:     u8[>..]&,
) -> u64, bool {
    let start_len = out.len;
    let pn = conn.next_pn;
    let pn_len = QUIC_DEFAULT_PN_LEN;

    var hdr_ok = false;
    if is_long {
        hdr_ok = header_encode(PacketHeader.Initial {
            version: QUIC_VERSION_1,
            dcid:    conn.remote_cid,
            scid:    conn.local_cid,
            pn_len:  pn_len,
        }, out);
    } else {
        hdr_ok = header_encode(PacketHeader.OneRtt {
            spin:      false,
            key_phase: false,
            dcid:      conn.remote_cid,
            pn_len:    pn_len,
        }, out);
    }

    if !hdr_ok {
        return 0, false;
    }
    if !pn_encode(pn, pn_len, out) {
        return 0, false;
    }
    if !frames_encode_batch(frames, out) {
        return 0, false;
    }

    let pkt_bytes = (out.len - start_len) as u64;
    conn.next_pn += 1;
    on_packet_sent(conn.cc, pkt_bytes);
    return pn, true;
}

// ---- Internal Buffer Helpers ----

fn alloc_tx_for_len(ring: u64, need_bytes: i64) -> i32 {
    let want_large = need_bytes > 4096;
    let id = seagull::tx_alloc(ring, want_large);
    if id >= 0 {
        return id;
    }
    if !want_large {
        return seagull::tx_alloc(ring, true);
    }
    return -1;
}

fn rx_append_slice(ring: u64, rx_id: u16, rx_off: u32, len: u32, out: u8[>..]&) -> bool {
    var tmp: u8[4096] = [0; 4096];
    var done: u32 = 0;
    while done < len {
        let rem = len - done;
        let chunk: u32 = if rem < 4096 { rem } else { 4096 };
        let rc = seagull::rx_read(ring, rx_id, rx_off + done, tmp[..chunk]);
        if rc < 0 || (rc as u32) != chunk {
            return false;
        }
        out.append(tmp[..chunk]);
        done += chunk;
    }
    return true;
}

fn stream_packet_wire_len(dcid_len: u8, stream_id: u64, offset: u64, data_len: i64) -> i64 {
    let sid_len = quic_varint_len(stream_id);
    let dlen_v = quic_varint_len(data_len as u64);
    if sid_len == 0 || dlen_v == 0 {
        return 0;
    }
    var off_len: i64 = 0;
    if offset > 0 {
        off_len = quic_varint_len(offset);
        if off_len == 0 {
            return 0;
        }
    }
    // 1-RTT header (1 + dcid_len) + PN (4) + STREAM frame type (1) + varints + payload
    return 1 + (dcid_len as i64) + QUIC_DEFAULT_PN_LEN + 1 + sid_len + off_len + dlen_v + data_len;
}

// ---- Async Coroutine Send / GSO Burst / Receive ----

// Encodes `frames` into a between-yield bump buffer, copies into a TX slab,
// transmits via `seagull_udp::send_dgram`, and frees the TX slab cleanly.
coro fn quic_send_frames(
    ep:         const QuicEndpoint&,
    conn:       QuicConnState&,
    is_long:    bool,
    frames:     const QuicFrame..[>..]&,
    ecn:        u8,
    timeout_ms: u32,
) -> u64, bool resume seagull::Event {
    var pn: u64 = 0;
    var tx_id: u16 = 0;
    var pkt_len: u32 = 0;
    var staged = false;

    // Inner block scopes the bump-stack buffer strictly before yielding.
    {
        let saved_pn = conn.next_pn;
        let saved_bif = conn.cc.bytes_in_flight;

        var pkt: u8[>..] = [];
        let encoded_pn, eok = quic_encode_packet(conn, is_long, frames, pkt);
        if eok && pkt.len > 0 {
            let raw_id = alloc_tx_for_len(seagull::reactor.ring, pkt.len);
            if raw_id >= 0 {
                let tid = raw_id as u16;
                let cap = seagull::tx_capacity(seagull::reactor.ring, tid) as i64;
                if pkt.len <= cap {
                    let written = seagull::tx_write(seagull::reactor.ring, tid, 0, pkt[..]);
                    if written == pkt.len as i32 {
                        pn = encoded_pn;
                        tx_id = tid;
                        pkt_len = pkt.len as u32;
                        staged = true;
                    } else {
                        seagull::tx_free(seagull::reactor.ring, tid);
                    }
                } else {
                    seagull::tx_free(seagull::reactor.ring, tid);
                }
            } else {
                seagull::shard_metrics.tx_alloc_fails += 1;
            }
        }

        if !staged {
            conn.next_pn = saved_pn;
            conn.cc.bytes_in_flight = saved_bif;
        }
    }

    if !staged {
        return 0, false;
    }

    let ok = seagull_udp::send_dgram(
        ep.fd,
        ep.fixed,
        tx_id,
        pkt_len,
        conn.peer,
        seagull::OptIp.None,
        ecn,
        0,
        0,
        timeout_ms,
    );
    seagull::tx_free(seagull::reactor.ring, tx_id);
    if !ok {
        return pn, false;
    }
    return pn, true;
}

// Packs up to `gso_burst_len(conn.cc, ...)` equal-sized 1-RTT `Stream` packets
// into a single TX slab and transmits them in one `UDP_SEGMENT` GSO `send_dgram`.
// Returns `(segments_sent, ok)`.
coro fn quic_send_gso_burst(
    ep:              const QuicEndpoint&,
    conn:            QuicConnState&,
    stream_id:       u64,
    payload:         const u8[:],
    seg_payload_len: u16,
    ecn:             u8,
    timeout_ms:      u32,
) -> u32, bool resume seagull::Event {
    if seg_payload_len == 0 || payload.len == 0 {
        return 0, false;
    }

    let seg_pl: i64 = seg_payload_len;
    let needed_segs: u32 = ((payload.len + seg_pl - 1) / seg_pl) as u32;
    var seg_count = gso_burst_len(conn.cc, needed_segs);
    if seg_count == 0 {
        return 0, false;
    }

    var tx_id: u16 = 0;
    var total_len: u32 = 0;
    var gso_stride: u16 = 0;
    var sent_segs: u32 = 0;
    var staged = false;

    // Inner block scopes bump-stack buffers strictly before yielding.
    {
        // Compute uniform segment wire size (all non-final segments padded to match).
        var target_seg_len: i64 = 0;
        var valid = true;
        for i in seg_count {
            let off: i64 = i * seg_pl;
            let rem: i64 = payload.len - off;
            let clen: i64 = if rem < seg_pl { rem } else { seg_pl };
            let wlen = stream_packet_wire_len(conn.remote_cid.len, stream_id, off as u64, clen);
            if wlen <= 0 || wlen > 65535 {
                valid = false;
                break;
            }
            if wlen > target_seg_len {
                target_seg_len = wlen;
            }
        }

        if valid && target_seg_len > 0 {
            let max_by_udp: u32 = (QUIC_MAX_UDP_GSO / target_seg_len) as u32;
            if max_by_udp == 0 {
                valid = false;
            } else if seg_count > max_by_udp {
                seg_count = max_by_udp;
            }
        }

        if valid && seg_count > 0 {
            let est_total: i64 = seg_count * target_seg_len;
            let raw_id = alloc_tx_for_len(seagull::reactor.ring, est_total);
            if raw_id >= 0 {
                let tid = raw_id as u16;
                let cap = seagull::tx_capacity(seagull::reactor.ring, tid) as i64;
                let max_by_cap: u32 = (cap / target_seg_len) as u32;
                if max_by_cap == 0 {
                    seagull::tx_free(seagull::reactor.ring, tid);
                } else {
                    if seg_count > max_by_cap {
                        seg_count = max_by_cap;
                    }

                    let saved_pn = conn.next_pn;
                    let saved_bif = conn.cc.bytes_in_flight;

                    var burst: u8[>..] = [];
                    var pack_ok = true;
                    for i in seg_count {
                        let off: i64 = i * seg_pl;
                        let rem: i64 = payload.len - off;
                        let clen: i64 = if rem < seg_pl { rem } else { seg_pl };
                        let raw_wlen = stream_packet_wire_len(conn.remote_cid.len, stream_id, off as u64, clen);

                        var frames: QuicFrame..[>..] = [];
                        frames.push(QuicFrame.Stream {
                            stream_id: stream_id,
                            offset:    off as u64,
                            fin:       false,
                            data:      payload[off..off + clen],
                        });
                        // Pad non-final segments (and any segment shorter than target_seg_len
                        // when its payload chunk is full-sized) so UDP_SEGMENT splits cleanly.
                        if (i + 1) < seg_count && raw_wlen < target_seg_len {
                            frames.push(QuicFrame.Padding { count: (target_seg_len - raw_wlen) as u32 });
                        }

                        let seg_start = burst.len;
                        let _, eok = quic_encode_packet(conn, false, frames, burst);
                        if !eok {
                            pack_ok = false;
                            break;
                        }
                        if (i + 1) < seg_count && (burst.len - seg_start) != target_seg_len {
                            pack_ok = false;
                            break;
                        }
                    }

                    if pack_ok && burst.len > 0 && burst.len <= cap {
                        let written = seagull::tx_write(seagull::reactor.ring, tid, 0, burst[..]);
                        if written == burst.len as i32 {
                            tx_id = tid;
                            total_len = burst.len as u32;
                            gso_stride = if seg_count > 1 { target_seg_len as u16 } else { 0 };
                            sent_segs = seg_count;
                            staged = true;
                        }
                    }

                    if !staged {
                        conn.next_pn = saved_pn;
                        conn.cc.bytes_in_flight = saved_bif;
                        seagull::tx_free(seagull::reactor.ring, tid);
                    }
                }
            } else {
                seagull::shard_metrics.tx_alloc_fails += 1;
            }
        }
    }

    if !staged {
        return 0, false;
    }

    let ok = seagull_udp::send_dgram(
        ep.fd,
        ep.fixed,
        tx_id,
        total_len,
        conn.peer,
        seagull::OptIp.None,
        ecn,
        gso_stride,
        0,
        timeout_ms,
    );
    seagull::tx_free(seagull::reactor.ring, tx_id);
    if !ok {
        return 0, false;
    }
    return sent_segs, true;
}

// Receives one UDP datagram (or UDP_GRO coalesced batch) via `seagull_udp::recv_dgram`,
// copies payload bytes respecting `meta.payload_offset` / `meta.payload_len` into
// `out_raw`, and immediately recycles `rx_id`.
coro fn quic_recv_packet(
    ep:         const QuicEndpoint&,
    timeout_ms: u32,
    meta:       seagull::DgramMeta&,
    out_raw:    u8[>..]&,
) -> bool resume seagull::Event {
    var rf = seagull_udp::recv_dgram { ep.fd, ep.fixed, timeout_ms, meta };
    var ev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, ev);
        guard more else { break; }
        ev = yield w;
    }
    let rx_id, ok = result(rf);
    if !ok {
        return false;
    }

    let copied = rx_append_slice(
        seagull::reactor.ring,
        rx_id,
        meta.payload_offset,
        meta.payload_len,
        out_raw,
    );
    seagull::rx_recycle(seagull::reactor.ring, rx_id);
    seagull::shard_metrics.rx_recycled += 1;
    return copied;
}
