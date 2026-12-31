// End-to-end live io_uring UDP loopback tests for seagull_quic transport:
//   1. Server + client QuicEndpoints with shard-steered ConnIds (cid_make_sharded)
//      and SO_ATTACH_REUSEPORT_CBPF CID filter verification
//   2. Initial (Crypto) with ECN=2 (ECT0) -> server decode + ECN accounting ->
//      HandshakeDone + Ack(ECN) reply -> client rtt_update + on_ack
//   3. UDP_SEGMENT GSO burst of 3 equal-sized 1-RTT Stream packets ->
//      server receives all 3 packets (handling GRO or separate datagrams),
//      decodes OneRtt + QuicFrame.Stream, verifies 100% byte-for-byte reassembly
import std;
import seagull      from "../../seagull";
import seagull_udp  from "../../seagull_udp";
import seagull_quic from "..";

namespace q = seagull_quic;

const GSO_SEG_PAYLOAD: u16 = 400;
const GSO_SEG_COUNT:   u32 = 3;
const GSO_TOTAL_BYTES: i64 = 1200;

fn zero_meta() -> seagull::DgramMeta {
    return seagull::DgramMeta {
        peer:           seagull::addr_any_v4(0),
        local_ip:       seagull::OptIp.None,
        ecn:            0,
        gro_size:       0,
        payload_offset: 0,
        payload_len:    0,
    };
}

// ---- Shared test state (live across coroutine yields) ----
var g_srv_ep:     q::QuicEndpoint  = q::quic_endpoint_empty(0, 1);
var g_cli_ep:     q::QuicEndpoint  = q::quic_endpoint_empty(3, 1);
var g_srv_conn:   q::QuicConnState = q::quic_conn_init(0, 1, 0, seagull::addr_any_v4(0));
var g_cli_conn:   q::QuicConnState = q::quic_conn_init(3, 1, 0, seagull::addr_any_v4(0));

var g_srv_meta:   seagull::DgramMeta = zero_meta();
var g_cli_meta:   seagull::DgramMeta = zero_meta();
var g_srv_raw:    u8[>..]            = [];
var g_cli_raw:    u8[>..]            = [];

var g_cli_frames: q::QuicFrame..[>..] = [];
var g_srv_frames: q::QuicFrame..[>..] = [];

var g_gso_payload:     u8[1200] = [0; 1200];
var g_srv_reassembled: u8[1200] = [0; 1200];

// ---- Phase 1 & 2 Coroutines: Handshake + ECN + RTT/CC + 3-Packet GSO Burst ----

coro fn quic_server_coro() -> bool resume seagull::Event {
    // --- Step 2: Receive client Initial (Crypto) with ECN=2 (ECT0) ---
    g_srv_meta = zero_meta();
    let raw_start1 = g_srv_raw.len;
    var rf1 = q::quic_recv_packet { g_srv_ep, 2000, g_srv_meta, g_srv_raw };
    var ev_r1 = seagull::Event.Started;
    loop {
        let w, more = resume(rf1, ev_r1);
        guard more else { break; }
        ev_r1 = yield w;
    }
    let rok1 = result(rf1);
    assert(rok1);
    assert(seagull::addr_port(g_srv_meta.peer) == g_cli_ep.local_port);
    assert(g_srv_meta.ecn == 2); // ECT0
    q::quic_record_ecn(g_srv_conn, g_srv_meta.ecn);
    assert(g_srv_conn.ect0_rx == 1 && g_srv_conn.ect1_rx == 0 && g_srv_conn.ce_rx == 0);

    var init_pn: u64 = 0;
    {
        let pkt1 = g_srv_raw[raw_start1..];
        var pos: i64 = 0;
        let hdr, hok = q::header_decode(pkt1, pos, g_srv_conn.local_cid.len);
        assert(hok);
        var pn_len: u8 = 0;
        match hdr {
            Initial h => {
                assert(h.version == q::QUIC_VERSION_1);
                assert(q::cid_eq(h.dcid, g_srv_conn.local_cid));
                assert(q::cid_eq(h.scid, g_cli_conn.local_cid));
                g_srv_conn.remote_cid = h.scid;
                g_srv_conn.peer = g_srv_meta.peer;
                pn_len = h.pn_len;
            },
            _ => assert(false),
        }

        let pn, pnok = q::pn_decode(pkt1, pos, pn_len);
        assert(pnok && pn == 0);
        init_pn = pn;
        g_srv_conn.largest_rx_pn = pn;

        var rx_frames: q::QuicFrame..[>..] = [];
        assert(q::frames_decode_batch(pkt1[pos..], rx_frames));
        assert(rx_frames.len == 1);
        var saw_crypto = false;
        for f in rx_frames {
            match f {
                Crypto &c => {
                    assert(c.offset == 0);
                    assert(c.data == "seagull-quic-client-hello");
                    saw_crypto = true;
                },
                _ => assert(false),
            }
        }
        assert(saw_crypto);
    }

    // Reply with HandshakeDone + Ack carrying ECN counts
    g_srv_conn.handshake_done = true;
    g_srv_frames.push(q::QuicFrame.HandshakeDone);
    g_srv_frames.push(q::QuicFrame.Ack {
        largest_acked: init_pn,
        ack_delay:     50,
        first_range:   0,
        ecn_present:   true,
        ect0:          g_srv_conn.ect0_rx,
        ect1:          g_srv_conn.ect1_rx,
        ce:            g_srv_conn.ce_rx,
    });

    var sf = q::quic_send_frames { g_srv_ep, g_srv_conn, false, g_srv_frames, 2, 2000 };
    var ev = seagull::Event.Started;
    loop {
        let w, more = resume(sf, ev);
        guard more else { break; }
        ev = yield w;
    }
    let reply_pn, sok = result(sf);
    assert(sok && reply_pn == 0);

    // --- Step 3: Receive 3 equal-sized 1-RTT Stream packets from GSO burst ---
    var rx_pkts: u32 = 0;
    var stream_chunks: u32 = 0;
    var expected_wire_len: u32 = 0;
    var reassembled_bytes: i64 = 0;

    while rx_pkts < GSO_SEG_COUNT {
        g_srv_meta = zero_meta();
        let raw_start = g_srv_raw.len;
        var rf = q::quic_recv_packet { g_srv_ep, 2000, g_srv_meta, g_srv_raw };
        var ev_r = seagull::Event.Started;
        loop {
            let w, more = resume(rf, ev_r);
            guard more else { break; }
            ev_r = yield w;
        }
        let rok = result(rf);
        assert(rok);
        assert(seagull::addr_port(g_srv_meta.peer) == g_cli_ep.local_port);
        assert(g_srv_meta.ecn == 2);
        q::quic_record_ecn(g_srv_conn, g_srv_meta.ecn);

        let nseg = seagull_udp::dgram_gro_count(g_srv_meta);
        assert(nseg >= 1);

        {
            for s in nseg {
                let abs_off, slen = seagull_udp::dgram_gro_segment(g_srv_meta, s);
                assert(slen > 0);
                assert(abs_off >= g_srv_meta.payload_offset);
                let rel_off = raw_start + (abs_off - g_srv_meta.payload_offset);
                let seg_end = rel_off + slen;
                assert(seg_end <= g_srv_raw.len);

                if expected_wire_len == 0 {
                    expected_wire_len = slen;
                } else {
                    assert(slen == expected_wire_len);
                }

                let seg = g_srv_raw[rel_off..seg_end];
                // Verify 1-RTT short header & BPF CID shard byte at offset 1 + cid_offset
                assert(!q::header_is_long(seg[0]));
                assert(seg[1 + (g_srv_ep.cid_offset as i64)] == g_srv_ep.shard_id);

                var pos: i64 = 0;
                let hdr, hok = q::header_decode(seg, pos, g_srv_conn.local_cid.len);
                assert(hok);
                var pn_len: u8 = 0;
                match hdr {
                    OneRtt h => {
                        assert(q::cid_eq(h.dcid, g_srv_conn.local_cid));
                        let sid, sid_ok = q::cid_extract_shard(h.dcid, g_srv_ep.cid_offset);
                        assert(sid_ok && sid == g_srv_ep.shard_id);
                        pn_len = h.pn_len;
                    },
                    _ => assert(false),
                }

                let pn, pnok = q::pn_decode(seg, pos, pn_len);
                assert(pnok && pn >= 1 && pn <= 3);
                if pn > g_srv_conn.largest_rx_pn {
                    g_srv_conn.largest_rx_pn = pn;
                }

                var frames: q::QuicFrame..[>..] = [];
                assert(q::frames_decode_batch(seg[pos..], frames));
                var got_stream = false;
                for f in frames {
                    match f {
                        Stream &st => {
                            assert(st.stream_id == 4);
                            assert(st.data.len == GSO_SEG_PAYLOAD);
                            let dst_off = st.offset as i64;
                            assert(dst_off >= 0 && dst_off + st.data.len <= GSO_TOTAL_BYTES);
                            for k in st.data.len {
                                g_srv_reassembled[dst_off + k] = st.data[k];
                            }
                            reassembled_bytes += st.data.len;
                            stream_chunks += 1;
                            got_stream = true;
                        },
                        Padding &p => {
                            assert(p.count > 0);
                        },
                        _ => assert(false),
                    }
                }
                assert(got_stream);
                rx_pkts += 1;
            }
        }
    }

    assert(rx_pkts == GSO_SEG_COUNT);
    assert(stream_chunks == GSO_SEG_COUNT);
    assert(reassembled_bytes == GSO_TOTAL_BYTES);
    assert(g_srv_conn.largest_rx_pn == 3);
    assert(g_srv_reassembled[..] == g_gso_payload[..]);
    return true;
}

coro fn quic_client_coro() -> bool resume seagull::Event {
    // --- Step 2: Send Initial (Crypto) with ECN=2 (ECT0) ---
    let t_send_ns = seagull::now_ns();
    let cwnd_before = g_cli_conn.cc.cwnd;

    g_cli_frames.push(q::QuicFrame.Crypto {
        offset: 0,
        data:   "seagull-quic-client-hello",
    });

    var sf = q::quic_send_frames { g_cli_ep, g_cli_conn, true, g_cli_frames, 2, 2000 };
    var ev1 = seagull::Event.Started;
    loop {
        let w, more = resume(sf, ev1);
        guard more else { break; }
        ev1 = yield w;
    }
    let init_pn, sok = result(sf);
    assert(sok && init_pn == 0);
    assert(g_cli_conn.next_pn == 1);
    let init_in_flight = g_cli_conn.cc.bytes_in_flight;
    assert(init_in_flight > 0);

    // Receive server's HandshakeDone + Ack (with ECN counts)
    g_cli_meta = zero_meta();
    let cli_raw_start = g_cli_raw.len;
    var rfc = q::quic_recv_packet { g_cli_ep, 2000, g_cli_meta, g_cli_raw };
    var ev_rc = seagull::Event.Started;
    loop {
        let w, more = resume(rfc, ev_rc);
        guard more else { break; }
        ev_rc = yield w;
    }
    let rok = result(rfc);
    assert(rok);
    let t_recv_ns = seagull::now_ns();
    assert(seagull::addr_port(g_cli_meta.peer) == g_srv_ep.local_port);
    assert(g_cli_meta.ecn == 2);
    q::quic_record_ecn(g_cli_conn, g_cli_meta.ecn);

    {
        let pkt = g_cli_raw[cli_raw_start..];
        var pos: i64 = 0;
        let hdr, hok = q::header_decode(pkt, pos, g_cli_conn.local_cid.len);
        assert(hok);
        var pn_len: u8 = 0;
        match hdr {
            OneRtt h => {
                assert(q::cid_eq(h.dcid, g_cli_conn.local_cid));
                pn_len = h.pn_len;
            },
            _ => assert(false),
        }

        let rpn, pnok = q::pn_decode(pkt, pos, pn_len);
        assert(pnok && rpn == 0);
        g_cli_conn.largest_rx_pn = rpn;

        var rx_frames: q::QuicFrame..[>..] = [];
        assert(q::frames_decode_batch(pkt[pos..], rx_frames));
        assert(rx_frames.len == 2);

        var saw_hs_done = false;
        var saw_ack = false;
        var ack_delay_us: u64 = 0;
        for f in rx_frames {
            match f {
                HandshakeDone => {
                    g_cli_conn.handshake_done = true;
                    saw_hs_done = true;
                },
                Ack &a => {
                    assert(a.largest_acked == init_pn);
                    assert(a.ecn_present);
                    assert(a.ect0 == 1 && a.ect1 == 0 && a.ce == 0);
                    ack_delay_us = a.ack_delay;
                    saw_ack = true;
                },
                _ => assert(false),
            }
        }
        assert(saw_hs_done && saw_ack);

        var rtt_us: u64 = (t_recv_ns - t_send_ns) / 1000;
        if rtt_us == 0 {
            rtt_us = 1;
        }
        q::rtt_update(g_cli_conn.rtt, rtt_us, ack_delay_us, true);
        q::on_ack(g_cli_conn.cc, init_in_flight, t_send_ns / 1000, false);

        assert(g_cli_conn.handshake_done);
        assert(g_cli_conn.rtt.has_sample);
        assert(g_cli_conn.rtt.min_rtt_us == rtt_us);
        assert(g_cli_conn.cc.bytes_in_flight == 0);
        assert(g_cli_conn.cc.cwnd == cwnd_before + init_in_flight);
    }

    // --- Step 3: Send GSO burst of 3 equal-sized 1-RTT Stream packets ---
    var gf = q::quic_send_gso_burst {
        g_cli_ep, g_cli_conn, 4, g_gso_payload[..], GSO_SEG_PAYLOAD, 2, 2000,
    };
    var ev2 = seagull::Event.Started;
    loop {
        let w, more = resume(gf, ev2);
        guard more else { break; }
        ev2 = yield w;
    }
    let burst_segs, gok = result(gf);
    assert(gok && burst_segs == GSO_SEG_COUNT);
    assert(g_cli_conn.next_pn == 1 + (GSO_SEG_COUNT as u64));
    assert(g_cli_conn.cc.bytes_in_flight > (GSO_TOTAL_BYTES as u64));
    return true;
}

// ---- Reactor callbacks ----
fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

var srv_slot:  u32 = 0;
var cli_slot:  u32 = 0;
var srv_frame: quic_server_coro = quic_server_coro {};
var cli_frame: quic_client_coro = quic_client_coro {};
var srv_done:  bool = false;
var cli_done:  bool = false;

fn step_quic(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot == srv_slot {
        let w, more = resume(srv_frame, ev);
        if !more {
            assert(result(srv_frame));
            srv_done = true;
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    assert(slot == cli_slot);
    let w, more = resume(cli_frame, ev);
    if !more {
        assert(result(cli_frame));
        cli_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn test_quic_transport_e2e() {
    let ok_init = seagull::reactor_init(seagull::ReactorConfig {
        sq_entries:          128,
        rx_count:            64,
        rx_size:             16384,
        tx_small_count:      32,
        tx_small_size:       4096,
        tx_large_count:      8,
        tx_large_size:       65536,
        dma_count:           4,
        dma_size:            4096,
        fixed_files_cap:     32,
        enable_latency_ring: true,
        enable_poll_ring:    false,
    });
    assert(ok_init);

    // 1. Verify SO_REUSEPORT + SO_ATTACH_REUSEPORT_CBPF CID filter attachment via quic_bind
    var bpf_ep, bpf_ok = q::quic_bind(seagull::addr_loopback_v4(0), 2, 4, 1, true);
    assert(bpf_ok && bpf_ep.fd >= 0 && bpf_ep.local_port > 0);
    assert(bpf_ep.shard_id == 2 && bpf_ep.cid_offset == 1);
    q::quic_close(bpf_ep);

    // Bind loopback server & client QuicEndpoints
    let srv_ep, srv_ok = q::quic_bind(seagull::addr_loopback_v4(0), 0, 1, 1, false);
    let cli_ep, cli_ok = q::quic_bind(seagull::addr_loopback_v4(0), 3, 1, 1, false);
    assert(srv_ok && cli_ok);
    assert(srv_ep.local_port > 0 && cli_ep.local_port > 0);
    g_srv_ep = srv_ep;
    g_cli_ep = cli_ep;

    // Initialize QuicConnStates with shard-steered ConnIds (cid_make_sharded)
    g_srv_conn = q::quic_conn_init(
        g_srv_ep.shard_id,
        g_srv_ep.cid_offset,
        0x5345525600000001,
        seagull::addr_loopback_v4(g_cli_ep.local_port),
    );
    g_cli_conn = q::quic_conn_init(
        g_cli_ep.shard_id,
        g_cli_ep.cid_offset,
        0x434C494500000002,
        seagull::addr_loopback_v4(g_srv_ep.local_port),
    );
    g_cli_conn.remote_cid = g_srv_conn.local_cid;

    let srv_sid, srv_sid_ok = q::cid_extract_shard(g_srv_conn.local_cid, g_srv_ep.cid_offset);
    let cli_sid, cli_sid_ok = q::cid_extract_shard(g_cli_conn.local_cid, g_cli_ep.cid_offset);
    assert(srv_sid_ok && srv_sid == g_srv_ep.shard_id);
    assert(cli_sid_ok && cli_sid == g_cli_ep.shard_id);
    print("  [ok] quic_bind + BPF CID filter + sharded QuicConnState init");

    // Prepare deterministic 3 x 400-byte GSO stream payload
    for i in GSO_TOTAL_BYTES {
        g_gso_payload[i] = ((i * 31 + 7) & 0xFF) as u8;
        g_srv_reassembled[i] = 0;
    }

    // Drive server + client coroutines on the real io_uring reactor
    srv_done = false;
    cli_done = false;
    srv_slot = seagull::task_alloc(0);
    srv_frame = quic_server_coro {};
    cli_slot = seagull::task_alloc(0);
    cli_frame = quic_client_coro {};

    let t0 = seagull::now_ns();
    seagull::task_wake(srv_slot, seagull::Event.Started);
    seagull::task_wake(cli_slot, seagull::Event.Started);

    while !srv_done || !cli_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_quic, noop_smp);
        assert(seagull::now_ns() - t0 < 5_000_000_000);
    }

    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    print("  [ok] Initial(Crypto)+ECN=2 -> HandshakeDone+Ack(ECN) -> RTT/CC update");
    print("  [ok] 3-packet UDP_SEGMENT GSO burst -> OneRtt Stream reassembly 100%");

    q::quic_close(g_srv_ep);
    q::quic_close(g_cli_ep);
    seagull::reactor_shutdown();
}

fn main() {
    test_quic_transport_e2e();
    print("ALL QUIC TRANSPORT TESTS PASSED");
}
