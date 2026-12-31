// End-to-end test of `smp.goose` (real `sg_smp.c` mesh + alien bridge + `ShardMsg..`)
// and `metrics.goose` (`ShardMetrics` + `TraceEvent..` flight recorder).
import std;
import seagull from "..";
import seagull.smp;
import seagull.metrics;

fn test_smp_mesh() {
    let mesh = seagull::smp_create(2, 16384);
    assert(mesh != 0);

    // Eventfds are valid for both shards.
    assert(seagull::smp_eventfd(mesh, 0) >= 0);
    assert(seagull::smp_eventfd(mesh, 1) >= 0);
    assert(!seagull::smp_has_pending(mesh, 0));
    assert(!seagull::smp_has_pending(mesh, 1));

    // Build a batch exercising EVERY `ShardMsg` variant, including variable-mode
    // `Addr..` (V4 & V6), `OptIp..` (None, V4, V6), and `u8[]` payloads.
    var tx: seagull::ShardMsg..[>..] = [];
    tx.push(seagull::ShardMsg.Shutdown);
    tx.push(seagull::ShardMsg.AdoptFd { fd: 42 });
    tx.push(seagull::ShardMsg.CancelTask { slot: 7, gen: 99 });
    tx.push(seagull::ShardMsg.MetricsReq { reply_shard: 0, req_id: 1001 });
    tx.push(seagull::ShardMsg.MetricsSnap {
        req_id: 1001, shard: 1, conns: 12, rx_in_use: 3, tx_in_use: 4,
        stalls: 1, cqes: 50000, smp_rx: 777,
    });
    tx.push(seagull::ShardMsg.SendBytes { conn_id: 55, data: "hello-tcp" });
    tx.push(seagull::ShardMsg.SendDgram {
        fd: 9,
        dst: seagull::Addr.V4 { ip: [10, 0, 0, 2], port: 443 },
        src: seagull::OptIp.V4 { ip: [10, 0, 0, 1] },
        ecn: 2,
        gso_size: 1200,
        data: "quic-v4",
    });
    tx.push(seagull::ShardMsg.SendDgram {
        fd: 10,
        dst: seagull::Addr.V6 {
            ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 8443,
        },
        src: seagull::OptIp.None,
        ecn: 0,
        gso_size: 0,
        data: "quic-v6",
    });
    tx.push(seagull::ShardMsg.AppPacket { tag: 0x1234, conn_id: 88, data: "mc-chunk" });

    // Shard 1 prepares to sleep; sending with wake_now=true should wake it once.
    assert(seagull::smp_prepare_sleep(mesh, 1));
    let rc_send = seagull::smp_send_batch(mesh, 0, 1, tx, true);
    assert(rc_send == 0);
    assert(seagull::smp_has_pending(mesh, 1));
    assert(seagull::smp_wakes_issued(mesh, 1) == 1);
    assert(seagull::smp_drain_eventfd(mesh, 1) == 0);

    // Send a single message with `smp_send_one` while shard 1 is awake (coalesced).
    let single: seagull::ShardMsg.. = seagull::ShardMsg.AdoptFd { fd: 108 };
    let rc_one = seagull::smp_send_one(mesh, 0, 1, single, true);
    assert(rc_one == 0);
    assert(seagull::smp_wakes_avoided(mesh, 1) >= 1);

    // Receive first batch on shard 1 from shard 0.
    // First try an undersized scratch buffer: sg_smp_pop_from returns -EMSGSIZE
    // and leaves the frame intact for retry with a sufficient buffer.
    var tiny: u8[4] = [0; 4];
    var scratch: u8[8192] = [0; 8192];
    var rx: seagull::ShardMsg..[>..] = [];
    assert(seagull::smp_recv_from(mesh, 0, 1, tiny[..], rx) < 0);
    assert(rx.len == 0);

    let n1 = seagull::smp_recv_from(mesh, 0, 1, scratch[..], rx);
    assert(n1 == 9);
    assert(rx.len == 9);

    // Verify every decoded variant & payload.
    var idx = 0;
    for m in rx {
        match m {
            Shutdown => { assert(idx == 0); },
            AdoptFd &a => { assert(idx == 1 && a.fd == 42); },
            CancelTask &c => { assert(idx == 2 && c.slot == 7 && c.gen == 99); },
            MetricsReq &r => { assert(idx == 3 && r.reply_shard == 0 && r.req_id == 1001); },
            MetricsSnap &s => {
                assert(idx == 4 && s.req_id == 1001 && s.shard == 1 && s.conns == 12);
                assert(s.rx_in_use == 3 && s.tx_in_use == 4 && s.stalls == 1);
                assert(s.cqes == 50000 && s.smp_rx == 777);
            },
            SendBytes &b => {
                assert(idx == 5 && b.conn_id == 55 && b.data[..] == "hello-tcp");
            },
            SendDgram &d => {
                if idx == 6 {
                    assert(d.fd == 9 && d.ecn == 2 && d.gso_size == 1200);
                    assert(d.data[..] == "quic-v4");
                    match d.dst {
                        V4 &v4 => { assert(v4.ip[0] == 10 && v4.ip[3] == 2 && v4.port == 443); },
                        V6 => { assert(false); },
                    }
                    match d.src {
                        V4 &s4 => { assert(s4.ip[0] == 10 && s4.ip[3] == 1); },
                        _ => { assert(false); },
                    }
                } else {
                    assert(idx == 7 && d.fd == 10 && d.ecn == 0 && d.gso_size == 0);
                    assert(d.data[..] == "quic-v6");
                    match d.dst {
                        V6 &v6 => { assert(v6.ip[0] == 0x20 && v6.ip[15] == 1 && v6.port == 8443); },
                        V4 => { assert(false); },
                    }
                    match d.src {
                        None => {},
                        _ => { assert(false); },
                    }
                }
            },
            AppPacket &p => {
                assert(idx == 8 && p.tag == 0x1234 && p.conn_id == 88 && p.data[..] == "mc-chunk");
            },
        }
        idx += 1;
    }

    // Receive the second frame (sent via `smp_send_one`).
    var rx2: seagull::ShardMsg..[>..] = [];
    let n2 = seagull::smp_recv_from(mesh, 0, 1, scratch[..], rx2);
    assert(n2 == 1);
    for m in rx2 {
        match m {
            AdoptFd &a => { assert(a.fd == 108); },
            _ => { assert(false); },
        }
    }

    // Ring is now empty.
    assert(seagull::smp_recv_from(mesh, 0, 1, scratch[..], rx2) == 0);
    assert(!seagull::smp_has_pending(mesh, 1));

    // Empty batch is a clean no-op.
    var empty_batch: seagull::ShardMsg..[>..] = [];
    assert(seagull::smp_send_batch(mesh, 0, 1, empty_batch, true) == 0);
    assert(!seagull::smp_has_pending(mesh, 1));

    // Test alien MPSC ingress bridge -> shard 0.
    var alien_tx: seagull::ShardMsg..[>..] = [];
    alien_tx.push(seagull::ShardMsg.AppPacket { tag: 7, conn_id: 999, data: "auth-ok" });
    alien_tx.push(seagull::ShardMsg.SendDgram {
        fd: 3,
        dst: seagull::Addr.V4 { ip: [127, 0, 0, 1], port: 53 },
        src: seagull::OptIp.V6 {
            ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        },
        ecn: 1,
        gso_size: 0,
        data: "dns",
    });

    assert(seagull::smp_prepare_sleep(mesh, 0));
    assert(seagull::alien_send_batch(mesh, 0, alien_tx) == 0);
    assert(seagull::smp_has_pending(mesh, 0));
    assert(seagull::smp_wakes_issued(mesh, 0) == 1);
    assert(seagull::smp_drain_eventfd(mesh, 0) == 0);

    var alien_rx: seagull::ShardMsg..[>..] = [];
    let na = seagull::alien_recv(mesh, 0, scratch[..], alien_rx);
    assert(na == 2);
    assert(alien_rx.len == 2);

    var aidx = 0;
    for m in alien_rx {
        match m {
            AppPacket &p => { assert(aidx == 0 && p.tag == 7 && p.conn_id == 999 && p.data[..] == "auth-ok"); },
            SendDgram &d => {
                assert(aidx == 1 && d.fd == 3 && d.ecn == 1 && d.data[..] == "dns");
                match d.src {
                    V6 &s6 => { assert(s6.ip[15] == 1); },
                    _ => { assert(false); },
                }
            },
            _ => { assert(false); },
        }
        aidx += 1;
    }

    assert(seagull::alien_recv(mesh, 0, scratch[..], alien_rx) == 0);
    assert(!seagull::smp_has_pending(mesh, 0));

    // Corrupt frame pushed raw must fail `from_bytes` verification cleanly (< 0).
    let garbage: u8[4] = [0xFF, 0xFF, 0xFF, 0xFF];
    assert(seagull::smp_push_raw(mesh, 1, 0, garbage[..], false) == 0);
    let bad_rc = seagull::smp_recv_from(mesh, 1, 0, scratch[..], alien_rx);
    assert(bad_rc < 0);

    // Test `smp_drain_all` across peer SPSC + alien simultaneously.
    let s_msg: seagull::ShardMsg.. = seagull::ShardMsg.Shutdown;
    let a_msg: seagull::ShardMsg.. = seagull::ShardMsg.CancelTask { slot: 3, gen: 11 };
    assert(seagull::smp_send_one(mesh, 1, 0, s_msg, false) == 0);
    assert(seagull::alien_send_one(mesh, 0, a_msg) == 0);
    var drained: seagull::ShardMsg..[>..] = [];
    let nd = seagull::smp_drain_all(mesh, 0, 2, scratch[..], drained);
    assert(nd == 2 && drained.len == 2);
    assert(!seagull::smp_has_pending(mesh, 0));

    seagull::smp_destroy(mesh);
    print("smp mesh + alien ok");
}

fn test_metrics_and_trace() {
    seagull::metrics_reset();
    assert(seagull::shard_metrics.conns_accepted == 0);
    assert(seagull::shard_metrics.stalls == 0);

    seagull::shard_metrics.conns_accepted += 5;
    seagull::shard_metrics.conns_active = 3;
    seagull::shard_metrics.conns_closed += 2;
    seagull::shard_metrics.timeouts += 1;
    seagull::shard_metrics.sqes_submitted += 100;
    seagull::shard_metrics.cqes_reaped += 99;
    seagull::shard_metrics.uring_enters += 10;
    seagull::shard_metrics.spin_hits += 40;
    seagull::shard_metrics.rx_recycled += 80;
    seagull::shard_metrics.tx_alloc_fails += 1;
    seagull::shard_metrics.smp_sent += 12;
    seagull::shard_metrics.smp_received += 11;
    seagull::shard_metrics.reclaim_runs += 2;
    seagull::shard_metrics.stalls += 1;

    assert(seagull::shard_metrics.conns_accepted == 5);
    assert(seagull::shard_metrics.conns_active == 3);
    assert(seagull::shard_metrics.cqes_reaped == 99);
    assert(seagull::shard_metrics.stalls == 1);

    seagull::metrics_reset();
    assert(seagull::shard_metrics.conns_accepted == 0);
    assert(seagull::shard_metrics.conns_active == 0);
    assert(seagull::shard_metrics.cqes_reaped == 0);
    assert(seagull::shard_metrics.stalls == 0);

    // Variable-mode Flight Recorder (`TraceEvent..[>..]`).
    seagull::trace_clear();
    seagull::trace_set_limits(4, 65536);
    assert(seagull::trace_count() == 0);
    assert(seagull::trace_bytes_len() == 0);

    seagull::trace_record(seagull::TraceEvent.Accept {
        ts_ns: 1000, slot: 1,
        peer: seagull::Addr.V4 { ip: [192, 168, 1, 10], port: 50000 },
    });
    seagull::trace_record(seagull::TraceEvent.Close {
        ts_ns: 2000, slot: 1, reason: 2, code: -104,
    });
    seagull::trace_record(seagull::TraceEvent.Stall {
        ts_ns: 3000, dur_us: 1500, group: 0, slot: 2,
    });
    seagull::trace_record(seagull::TraceEvent.Timeout {
        ts_ns: 4000, slot: 3, kind: 1,
    });
    assert(seagull::trace_count() == 4);
    let packed_bytes = seagull::trace_bytes_len();
    assert(packed_bytes > 0);

    // Snapshot round-trip via `from_bytes`.
    let snap = seagull::trace_to_bytes();
    let decoded, ok = from_bytes<seagull::TraceEvent..[>..]>(snap[..]);
    assert(ok && decoded.len == 4);

    // 5th event triggers bounded ring wrap/clear and records cleanly.
    seagull::trace_record(seagull::TraceEvent.DiskSlow {
        ts_ns: 5000, dur_us: 9000, bytes: 65536, is_write: true,
    });
    assert(seagull::trace_count() == 1);
    assert(seagull::trace_wraps >= 1);

    let snap2 = seagull::trace_to_bytes();
    let decoded2, ok2 = from_bytes<seagull::TraceEvent..[>..]>(snap2[..]);
    assert(ok2 && decoded2.len == 1);
    for ev in decoded2 {
        match ev {
            DiskSlow &d => {
                assert(d.ts_ns == 5000 && d.dur_us == 9000 && d.bytes == 65536 && d.is_write);
            },
            _ => { assert(false); },
        }
    }

    seagull::trace_clear();
    assert(seagull::trace_count() == 0);
    assert(seagull::trace_bytes_len() == 0);

    // Test IPv6 Accept + byte-budget wrap.
    seagull::trace_set_limits(4096, 40);
    seagull::trace_record(seagull::TraceEvent.Accept {
        ts_ns: 6000, slot: 9,
        peer: seagull::Addr.V6 {
            ip: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 443,
        },
    });
    let v6_bytes = seagull::trace_bytes_len();
    assert(v6_bytes > 20);
    seagull::trace_record(seagull::TraceEvent.Accept {
        ts_ns: 7000, slot: 10,
        peer: seagull::Addr.V4 { ip: [10, 0, 0, 5], port: 80 },
    });
    // Now bytes >= 40, so next record must wrap/clear.
    let wraps_before = seagull::trace_wraps;
    seagull::trace_record(seagull::TraceEvent.Timeout {
        ts_ns: 8000, slot: 10, kind: 3,
    });
    assert(seagull::trace_wraps == wraps_before + 1);
    assert(seagull::trace_count() == 1);

    seagull::trace_clear();
    assert(seagull::trace_count() == 0);
    assert(seagull::trace_bytes_len() == 0);
    print("metrics + trace ok (4 events packed in ", packed_bytes, " bytes)");
}

fn main() {
    test_smp_mesh();
    test_metrics_and_trace();
    print("ALL SMP + METRICS TESTS PASSED");
}
