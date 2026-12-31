// Unit tests for seagull_quic wire codec (RFC 9000) and recovery/CC (RFC 9002).
import seagull      from "../../seagull";
import seagull_udp  from "../../seagull_udp";
import seagull_quic from "..";

namespace q = seagull_quic;

fn test_varint_boundaries() {
    let cases: u64[10] = [
        0,
        1,
        63,
        64,
        16383,
        16384,
        1073741823,
        1073741824,
        4611686018427387903,
        151288809941952652, // RFC 9000 §A.1 example (0xc2197c5eff14e88c)
    ];
    let expected_lens: i64[10] = [1, 1, 1, 2, 2, 4, 4, 8, 8, 8];

    var wire: u8[>..] = [];
    for i in 10 {
        let v = cases[i];
        let elen = expected_lens[i];
        assert(q::quic_varint_len(v) == elen);
        let before = wire.len;
        assert(q::quic_varint_encode(v, wire));
        assert(wire.len - before == elen);
    }

    // Verify RFC 9000 §A.1 exact wire encoding for 151288809941952652.
    var rfc_ex: u8[>..] = [];
    assert(q::quic_varint_encode(151288809941952652, rfc_ex));
    let expected_rfc: u8[8] = [0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8, 0x8C];
    assert(rfc_ex == expected_rfc);

    // Decode all concatenated varints back and verify values & cursor advance.
    var pos: i64 = 0;
    for i in 10 {
        let start = pos;
        let dec, ok = q::quic_varint_decode(wire, pos);
        assert(ok);
        assert(dec == cases[i]);
        assert(pos - start == expected_lens[i]);
    }
    assert(pos == wire.len);

    // Overflow (> 62 bits) must be rejected cleanly.
    var bad: u8[>..] = [];
    assert(q::quic_varint_len(q::QUIC_VARINT_MAX + 1) == 0);
    assert(!q::quic_varint_encode(q::QUIC_VARINT_MAX + 1, bad));
    assert(bad.len == 0);

    // Truncated buffer decode must fail without advancing pos.
    let trunc: u8[1] = [0x40]; // 2-byte prefix with only 1 byte available
    var tpos: i64 = 0;
    let _, tok = q::quic_varint_decode(trunc, tpos);
    assert(!tok);
    assert(tpos == 0);
}

fn test_sharded_cid_and_headers() {
    // Generate sharded CIDs for different shards and offsets (for BPF steering).
    let dcid_s3 = q::cid_make_sharded(3, 0, 0x1122334455667788);
    let dcid_s7 = q::cid_make_sharded(7, 4, 0xAABBCCDDEEFF0011);
    let dcid_s3_b = q::cid_make_sharded(3, 0, 0x1122334455667789);
    let scid = q::cid_make_sharded(1, 2, 0x0102030405060708);

    assert(dcid_s3.len == q::SHARDED_CID_LEN);
    assert(!q::cid_eq(dcid_s3, dcid_s3_b));

    let s3, ok3 = q::cid_extract_shard(dcid_s3, 0);
    assert(ok3 && s3 == 3);
    let s7, ok7 = q::cid_extract_shard(dcid_s7, 4);
    assert(ok7 && s7 == 7);

    // Long Header round-trips: Initial, ZeroRtt, Handshake, Retry
    let long_headers: q::PacketHeader[4] = [
        q::PacketHeader.Initial   { version: q::QUIC_VERSION_1, dcid: dcid_s3, scid: scid, pn_len: 2 },
        q::PacketHeader.ZeroRtt   { version: q::QUIC_VERSION_1, dcid: dcid_s7, scid: scid, pn_len: 4 },
        q::PacketHeader.Handshake { version: q::QUIC_VERSION_1, dcid: dcid_s3, scid: scid, pn_len: 1 },
        q::PacketHeader.Retry     { version: q::QUIC_VERSION_2, dcid: dcid_s7, scid: scid },
    ];

    var lbuf: u8[>..] = [];
    for i in 4 {
        assert(q::header_encode(long_headers[i], lbuf));
    }

    var lpos: i64 = 0;
    let h0, ok0 = q::header_decode(lbuf, lpos, dcid_s3.len);
    assert(ok0);
    match h0 {
        Initial h => {
            assert(h.version == q::QUIC_VERSION_1);
            assert(h.pn_len == 2);
            assert(q::cid_eq(h.dcid, dcid_s3));
            assert(q::cid_eq(h.scid, scid));
        },
        _ => assert(false),
    }

    let h1, ok1 = q::header_decode(lbuf, lpos, dcid_s3.len);
    assert(ok1);
    match h1 {
        ZeroRtt h => {
            assert(h.version == q::QUIC_VERSION_1);
            assert(h.pn_len == 4);
            assert(q::cid_eq(h.dcid, dcid_s7));
            assert(q::cid_eq(h.scid, scid));
        },
        _ => assert(false),
    }

    let h2, ok2 = q::header_decode(lbuf, lpos, dcid_s3.len);
    assert(ok2);
    match h2 {
        Handshake h => {
            assert(h.version == q::QUIC_VERSION_1);
            assert(h.pn_len == 1);
            assert(q::cid_eq(h.dcid, dcid_s3));
            assert(q::cid_eq(h.scid, scid));
        },
        _ => assert(false),
    }

    let h3, okr = q::header_decode(lbuf, lpos, dcid_s3.len);
    assert(okr);
    match h3 {
        Retry h => {
            assert(h.version == q::QUIC_VERSION_2);
            assert(q::cid_eq(h.dcid, dcid_s7));
            assert(q::cid_eq(h.scid, scid));
        },
        _ => assert(false),
    }
    assert(lpos == lbuf.len);

    // Short Header (1-RTT) round-trip + BPF shard-ID byte offset verification.
    let short_hdr = q::PacketHeader.OneRtt {
        spin:      true,
        key_phase: true,
        dcid:      dcid_s7,
        pn_len:    3,
    };
    var sbuf: u8[>..] = [];
    assert(q::header_encode(short_hdr, sbuf));
    assert(q::pn_encode(0x010203, 3, sbuf));
    assert(!q::header_is_long(sbuf[0]));
    // Short header layout: byte 0 = flags, bytes 1..1+dcid.len = DCID.
    // So shard_id at cid_offset=4 sits at UDP payload byte 1 + 4 = 5!
    assert(sbuf[1 + 4] == 7);

    var spos: i64 = 0;
    let sh, sok = q::header_decode(sbuf, spos, dcid_s7.len);
    assert(sok);
    match sh {
        OneRtt h => {
            assert(h.spin);
            assert(h.key_phase);
            assert(h.pn_len == 3);
            assert(q::cid_eq(h.dcid, dcid_s7));
            let extracted, eok = q::cid_extract_shard(h.dcid, 4);
            assert(eok && extracted == 7);
        },
        _ => assert(false),
    }
    let pn, pnok = q::pn_decode(sbuf, spos, 3);
    assert(pnok && pn == 0x010203);
    assert(spos == sbuf.len);

    // Zero-length CIDs on Long Header + Fixed-bit validation
    let empty_cid = q::cid_empty();
    let zhdr = q::PacketHeader.Initial { version: q::QUIC_VERSION_1, dcid: empty_cid, scid: empty_cid, pn_len: 1 };
    var zbuf: u8[>..] = [];
    assert(q::header_encode(zhdr, zbuf));
    var zpos: i64 = 0;
    let zd, zok = q::header_decode(zbuf, zpos, 0);
    assert(zok && zpos == zbuf.len);
    assert(q::header_dcid(zd).len == 0);

    // Packet with Fixed Bit == 0 must be rejected without advancing pos
    let bad_fixed: u8[2] = [0x00, 0x01];
    var bpos: i64 = 0;
    let _, bok = q::header_decode(bad_fixed, bpos, 1);
    assert(!bok && bpos == 0);
}

fn test_variable_mode_frames_batch() {
    var tx_frames: q::QuicFrame..[>..] = [];
    tx_frames.push(q::QuicFrame.Padding { count: 4 });
    tx_frames.push(q::QuicFrame.Ping);
    tx_frames.push(q::QuicFrame.Ack {
        largest_acked: 42,
        ack_delay:     150,
        first_range:   5,
        ecn_present:   false,
        ect0:          0,
        ect1:          0,
        ce:            0,
    });
    tx_frames.push(q::QuicFrame.Ack {
        largest_acked: 1000,
        ack_delay:     25,
        first_range:   12,
        ecn_present:   true,
        ect0:          900,
        ect1:          10,
        ce:            2,
    });
    tx_frames.push(q::QuicFrame.Crypto {
        offset: 0,
        data:   "client-hello-tls13",
    });
    tx_frames.push(q::QuicFrame.Stream {
        stream_id: 4,
        offset:    0,
        fin:       false,
        data:      "hello seagull",
    });
    tx_frames.push(q::QuicFrame.Stream {
        stream_id: 4,
        offset:    13,
        fin:       true,
        data:      " quic!",
    });
    tx_frames.push(q::QuicFrame.MaxData { limit: 1_048_576 });
    tx_frames.push(q::QuicFrame.MaxStreamData { stream_id: 4, limit: 262_144 });
    tx_frames.push(q::QuicFrame.ConnectionClose {
        is_app:     false,
        error_code: 0x0A, // PROTOCOL_VIOLATION
        frame_type: 0x06,
        reason:     "bad crypto",
    });
    tx_frames.push(q::QuicFrame.ConnectionClose {
        is_app:     true,
        error_code: 0x100,
        frame_type: 0,
        reason:     "app shutdown",
    });
    tx_frames.push(q::QuicFrame.HandshakeDone);

    // Encode entire variable-mode batch into a bump-stack byte buffer.
    var wire: u8[>..] = [];
    assert(q::frames_encode_batch(tx_frames, wire));
    assert(wire.len > 0);

    // Decode back into a fresh variable-mode QuicFrame..[>..] batch.
    var rx_frames: q::QuicFrame..[>..] = [];
    assert(q::frames_decode_batch(wire, rx_frames));
    assert(rx_frames.len == tx_frames.len);

    var idx: i64 = 0;
    for f in rx_frames {
        if idx == 0 {
            match f {
                Padding &p => assert(p.count == 4),
                _ => assert(false),
            }
        } else if idx == 1 {
            match f {
                Ping => {},
                _ => assert(false),
            }
        } else if idx == 2 {
            match f {
                Ack &a => {
                    assert(a.largest_acked == 42);
                    assert(a.ack_delay == 150);
                    assert(a.first_range == 5);
                    assert(!a.ecn_present);
                    assert(a.ect0 == 0 && a.ect1 == 0 && a.ce == 0);
                },
                _ => assert(false),
            }
        } else if idx == 3 {
            match f {
                Ack &a => {
                    assert(a.largest_acked == 1000);
                    assert(a.ack_delay == 25);
                    assert(a.first_range == 12);
                    assert(a.ecn_present);
                    assert(a.ect0 == 900 && a.ect1 == 10 && a.ce == 2);
                },
                _ => assert(false),
            }
        } else if idx == 4 {
            match f {
                Crypto &c => {
                    assert(c.offset == 0);
                    assert(c.data == "client-hello-tls13");
                },
                _ => assert(false),
            }
        } else if idx == 5 {
            match f {
                Stream &s => {
                    assert(s.stream_id == 4);
                    assert(s.offset == 0);
                    assert(!s.fin);
                    assert(s.data == "hello seagull");
                },
                _ => assert(false),
            }
        } else if idx == 6 {
            match f {
                Stream &s => {
                    assert(s.stream_id == 4);
                    assert(s.offset == 13);
                    assert(s.fin);
                    assert(s.data == " quic!");
                },
                _ => assert(false),
            }
        } else if idx == 7 {
            match f {
                MaxData &m => assert(m.limit == 1_048_576),
                _ => assert(false),
            }
        } else if idx == 8 {
            match f {
                MaxStreamData &m => assert(m.stream_id == 4 && m.limit == 262_144),
                _ => assert(false),
            }
        } else if idx == 9 {
            match f {
                ConnectionClose &c => {
                    assert(!c.is_app);
                    assert(c.error_code == 0x0A);
                    assert(c.frame_type == 0x06);
                    assert(c.reason == "bad crypto");
                },
                _ => assert(false),
            }
        } else if idx == 10 {
            match f {
                ConnectionClose &c => {
                    assert(c.is_app);
                    assert(c.error_code == 0x100);
                    assert(c.frame_type == 0);
                    assert(c.reason == "app shutdown");
                },
                _ => assert(false),
            }
        } else if idx == 11 {
            match f {
                HandshakeDone => {},
                _ => assert(false),
            }
        }
        idx += 1;
    }
    assert(idx == 12);

    // Verify STREAM frame without LEN bit (0x08 | FIN=0x01 -> 0x09) consumes rest of buffer.
    let tail_stream: u8[6] = [0x09, 0x08, 'o', 'k', '!', '\n'];
    var tpos: i64 = 0;
    let tf, tfok = q::frame_decode(tail_stream, tpos);
    assert(tfok && tpos == tail_stream.len);
    match tf {
        Stream &s => {
            assert(s.stream_id == 8);
            assert(s.offset == 0);
            assert(s.fin);
            assert(s.data == "ok!\n");
        },
        _ => assert(false),
    }

    // Verify ACK frame with an additional range (range_count = 1) decodes cleanly.
    // type=0x02, largest=20, delay=5, range_count=1, first_range=2, gap=1, range1=3
    let multi_ack: u8[7] = [0x02, 20, 5, 1, 2, 1, 3];
    var apos: i64 = 0;
    let af, afok = q::frame_decode(multi_ack, apos);
    assert(afok && apos == multi_ack.len);
    match af {
        Ack &a => {
            assert(a.largest_acked == 20);
            assert(a.ack_delay == 5);
            assert(a.first_range == 2);
            assert(!a.ecn_present);
        },
        _ => assert(false),
    }

    // Truncated CRYPTO frame (claims 100 bytes, only 2 present) must fail cleanly.
    let trunc_crypto: u8[5] = [0x06, 0x00, 0x40, 0x64, 0xAA];
    var cpos: i64 = 0;
    let _, cfok = q::frame_decode(trunc_crypto, cpos);
    assert(!cfok && cpos == 0);
}

fn test_rtt_and_newreno_cc() {
    // ---- RFC 9002 RTT & PTO ----
    var rtt = q::rtt_init();
    assert(!rtt.has_sample);
    assert(rtt.smoothed_rtt_us == 333_000);
    assert(rtt.rttvar_us == 166_500);
    // Initial PTO: 333_000 + 4*166_500 + 25_000 = 1_024_000 us -> 1024 ms
    assert(rtt.pto_ms() == 1024);
    assert(rtt.pto_ms(1) == 2048); // backoff 2^1

    // First RTT sample: 40 ms
    rtt.rtt_update(40_000, 5_000);
    assert(rtt.has_sample);
    assert(rtt.min_rtt_us == 40_000);
    assert(rtt.smoothed_rtt_us == 40_000);
    assert(rtt.rttvar_us == 20_000);
    // PTO = 40_000 + 4*20_000 + 25_000 = 145_000 us -> 145 ms
    assert(rtt.pto_ms() == 145);

    // Second sample: 50 ms with 6 ms ack_delay -> adjusted_rtt = 44 ms
    // |40000 - 44000| = 4000
    // rttvar = (3*20000 + 4000)/4 = 16000
    // smoothed_rtt = (7*40000 + 44000)/8 = 40500
    rtt.rtt_update(50_000, 6_000);
    assert(rtt.min_rtt_us == 40_000);
    assert(rtt.rttvar_us == 16_000);
    assert(rtt.smoothed_rtt_us == 40_500);

    // Sample with ack_delay > max_ack_delay (25 ms) gets clamped to 25 ms
    // 80_000 - 25_000 = 55_000 (>= min_rtt 40_000)
    rtt.rtt_update(80_000, 100_000, true);
    assert(rtt.smoothed_rtt_us == (7 * 40_500 + 55_000) / 8);

    // ---- RFC 9002 NewReno CC + ECN-CE + UDP_GSO Burst ----
    let mss: u64 = seagull_udp::DEFAULT_MTU;
    var cc = q::cc_init(mss);
    assert(cc.cwnd == 10 * mss); // 12_000 bytes
    assert(cc.ssthresh == q::SSTHRESH_INFINITY);
    assert(cc.can_send(mss));
    assert(cc.gso_burst_len() == 10);

    // Send 4 packets in flight
    cc.on_packet_sent(4 * mss);
    assert(cc.bytes_in_flight == 4 * mss);
    assert(cc.gso_burst_len() == 6);

    // Slow Start ACK: cwnd grows by acked_bytes (4 MSS -> 14 MSS)
    cc.on_ack(4 * mss, 100_000);
    assert(cc.bytes_in_flight == 0);
    assert(cc.cwnd == 14 * mss); // 16_800 bytes
    assert(cc.gso_burst_len() == 14);
    assert(cc.gso_burst_len(8) == 8); // honors max_segments cap

    // ECN-CE signal triggers half cwnd reduction and enters congestion recovery
    cc.on_packet_sent(2 * mss);
    assert(cc.on_ecn_ce(1, 200_000, 250_000));
    assert(cc.cwnd == 7 * mss);     // 8_400 bytes
    assert(cc.ssthresh == 7 * mss); // 8_400 bytes
    assert(cc.in_recovery);

    // Repeated ECN-CE with same count does NOT trigger again
    assert(!cc.on_ecn_ce(1, 210_000, 260_000));
    assert(cc.cwnd == 7 * mss);

    // Packet loss sent BEFORE recovery start does NOT double-reduce cwnd
    cc.on_loss(mss, 200_000, 260_000);
    assert(cc.cwnd == 7 * mss);
    assert(cc.bytes_in_flight == mss);

    // ACK for packet sent during recovery does NOT grow cwnd
    cc.on_ack(mss, 210_000);
    assert(cc.cwnd == 7 * mss);
    assert(cc.bytes_in_flight == 0);

    // Packet sent AFTER recovery start enters Congestion Avoidance (cwnd >= ssthresh)
    cc.on_packet_sent(7 * mss);
    assert(!cc.can_send(1));
    assert(cc.gso_burst_len() == 0);

    // ACK 7 * mss (a full cwnd) -> in congestion avoidance, cwnd grows by ~1 MSS
    let cwnd_before = cc.cwnd;
    cc.on_ack(7 * mss, 300_000);
    assert(cc.cwnd == cwnd_before + mss); // 8 * mss
    assert(cc.gso_burst_len() == 8);

    // New loss after recovery reduces cwnd again, floored at 2 * mss
    cc.on_loss(0, 350_000, 400_000);
    assert(cc.cwnd == 4 * mss);
    cc.on_loss(0, 450_000, 500_000);
    assert(cc.cwnd == 2 * mss);
    cc.on_loss(0, 550_000, 600_000);
    assert(cc.cwnd == 2 * mss); // floor at minimum_window (2 * MSS)
    assert(cc.gso_burst_len() == 2);
}

fn main() {
    assert(q::INITIAL_MTU == 1200);
    test_varint_boundaries();
    test_sharded_cid_and_headers();
    test_variable_mode_frames_batch();
    test_rtt_and_newreno_cc();
    print("seagull_quic wire + recovery tests ok");
}
