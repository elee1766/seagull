// Multi-shard QUIC-ready UDP echo server built on seagull + seagull_udp.
// Demonstrates:
//   - CPU-pinned multi-shard execution (thread_fn + Placement.MaxSpread + SMP mesh + signalfd)
//   - SO_REUSEPORT per-shard UDP sockets with QUIC options (PKTINFO, ECN, PMTUD, UDP_GRO)
//   - SO_ATTACH_REUSEPORT_CBPF QUIC short-header CID shard steering
//   - Multishot IORING_OP_RECVMSG + GRO segment loop (dgram_gro_count / dgram_gro_segment)
//   - Pipelined UDP_SEGMENT GSO echo responses preserving peer, PKTINFO local_ip, and ECN
import std;
import seagull     from "../packages/seagull";
import seagull.shard;
import seagull_udp from "../packages/seagull_udp";

const LISTEN_PORT:           u16 = 4433;
const MAX_SHARDS:            u32 = 4;
const CID_SHARD_BYTE_OFFSET: u32 = 1;           // Byte 0: QUIC short header flags; byte 1: CID shard byte
const WAIT_TIMEOUT_NS:       u64 = 250_000_000; // 250 ms poll wake timeout

const UD_RECV:   u64 = 1;
const UD_WAKE:   u64 = 2;
const UD_SIGNAL: u64 = 3;
const UD_CANCEL: u64 = 4;
const UD_SEND_BASE: u64 = 0x10000;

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

fn broadcast_shutdown(mesh: u64, src_shard: u32, num_shards: u32) {
    if mesh == 0 {
        return;
    }
    let msg: seagull::ShardMsg.. = seagull::ShardMsg.Shutdown;
    for dst in num_shards {
        if dst != src_shard {
            let _ = seagull::smp_send_one(mesh, src_shard, dst, msg, true);
        }
    }
}

thread_fn shard_main(spec: seagull::ShardSpec, port: u16) {
    let _ = seagull::pin_thread(spec.cpu_id);

    let ring = seagull::ring_create(
        256,
        128, 16384,  // RX PBUF_RING: 128 x 16 KiB (room for coalesced UDP_GRO batches)
        128, 4096,   // TX small slab
        32,  65536,  // TX large slab (for multi-segment UDP_SEGMENT GSO bursts)
        4,   4096,   // DMA slab (unused)
        64,          // fixed files
        false,
        false,
    );
    if ring == 0 {
        if spec.shard_id == 0 {
            qput(false);
        }
        print("shard ", spec.shard_id, ": ring_create failed");
        return;
    }

    if spec.stall_detector != 0 {
        seagull::stall_register_shard(spec.stall_detector, spec.shard_id);
    }

    // Bind per-shard SO_REUSEPORT UDP socket with QUIC options (PKTINFO, ECN, PMTUD, UDP_GRO).
    let raw_fd = seagull_udp::udp_bind(seagull::addr_any_v4(port), true, true);
    if raw_fd < 0 {
        if spec.shard_id == 0 {
            qput(false);
        }
        print("shard ", spec.shard_id, ": udp_bind failed rc=", raw_fd);
        seagull::ring_destroy(ring);
        return;
    }

    // Shard 0 attaches the SO_ATTACH_REUSEPORT_CBPF QUIC CID filter for the reuseport group.
    if spec.shard_id == 0 {
        let rc = seagull_udp::udp_attach_cid_filter(raw_fd, spec.num_shards, CID_SHARD_BYTE_OFFSET);
        if rc < 0 {
            print("shard 0: udp_attach_cid_filter failed rc=", rc);
            qput(false);
            seagull::close_sync(raw_fd);
            seagull::ring_destroy(ring);
            return;
        }
        qput(true);
    }

    let fixed_slot = seagull::file_register(ring, raw_fd);
    let use_fixed = fixed_slot >= 0;
    let io_fd = if use_fixed { fixed_slot } else { raw_fd };

    // Arm multishot IORING_OP_RECVMSG + SMP eventfd + optional signalfd polls.
    assert(seagull::submit_recvmsg(ring, seagull::RING_MAIN, io_fd, use_fixed, true, UD_RECV) == 0);
    var recv_armed = true;

    if spec.smp_mesh != 0 {
        let efd = seagull::smp_eventfd(spec.smp_mesh, spec.shard_id);
        if efd >= 0 {
            let _ = seagull::submit_poll_add(ring, seagull::RING_MAIN, efd, seagull::POLLIN, false, UD_WAKE);
        }
    }
    if spec.signal_fd >= 0 {
        let _ = seagull::submit_poll_add(ring, seagull::RING_MAIN, spec.signal_fd, seagull::POLLIN, false, UD_SIGNAL);
    }

    var ud_buf:  u64[128] = [0; 128];
    var res_buf: i32[128] = [0; 128];
    var fl_buf:  u32[128] = [0; 128];
    var bid_buf: u16[128] = [0; 128];
    var smp_scratch: u8[4096] = [0; 4096];
    var smp_inbox: seagull::ShardMsg..[>..] = [];
    var meta = zero_meta();

    var stop = false;
    var sent_shutdown = false;
    var inflight_sends: u32 = 0;
    var dgrams_rx: u64 = 0;
    var gro_segs_rx: u64 = 0;
    var dgrams_tx: u64 = 0;
    var bytes_echoed: u64 = 0;

    while !stop {
        let got = seagull::ring_submit_and_wait(
            ring, seagull::RING_MAIN, 1, WAIT_TIMEOUT_NS,
            ud_buf[..], res_buf[..], fl_buf[..], bid_buf[..],
        );
        if got <= 0 {
            continue;
        }

        if spec.stall_detector != 0 {
            seagull::stall_enter_turn(spec.stall_detector, spec.shard_id, seagull::now_ns(), 0, 0);
        }

        for i in got {
            let ud = ud_buf[i];
            let res = res_buf[i];
            let fl = fl_buf[i];
            let bid = bid_buf[i];

            if (fl & seagull::CQE_F_NOTIF) != 0 || ud == UD_CANCEL {
                continue;
            }

            if ud == UD_SIGNAL {
                if spec.signal_fd >= 0 && seagull::signalfd_drain(spec.signal_fd) > 0 {
                    stop = true;
                    if spec.shard_id == 0 && !sent_shutdown {
                        broadcast_shutdown(spec.smp_mesh, spec.shard_id, spec.num_shards);
                        sent_shutdown = true;
                    }
                }
                continue;
            }

            if ud == UD_WAKE {
                if spec.smp_mesh != 0 {
                    let _ = seagull::smp_drain_eventfd(spec.smp_mesh, spec.shard_id);
                    smp_inbox.clear();
                    let nmsg = seagull::smp_drain_all(
                        spec.smp_mesh, spec.shard_id, spec.num_shards,
                        smp_scratch[..], smp_inbox,
                    );
                    if nmsg > 0 {
                        for m in smp_inbox {
                            match m {
                                Shutdown => { stop = true; },
                                _ => {},
                            }
                        }
                    }
                    if !stop {
                        let efd = seagull::smp_eventfd(spec.smp_mesh, spec.shard_id);
                        if efd >= 0 {
                            let _ = seagull::submit_poll_add(ring, seagull::RING_MAIN, efd, seagull::POLLIN, false, UD_WAKE);
                        }
                    }
                }
                continue;
            }

            if ud >= UD_SEND_BASE {
                let tx_id = (ud - UD_SEND_BASE) as u16;
                seagull::tx_free(ring, tx_id);
                if inflight_sends > 0 {
                    inflight_sends -= 1;
                }
                if res > 0 {
                    dgrams_tx += 1;
                    bytes_echoed += res as u64;
                }
                continue;
            }

            if ud == UD_RECV {
                if (fl & seagull::CQE_F_MORE) == 0 {
                    recv_armed = false;
                }
                if res > 0 && (fl & seagull::CQE_F_BUFFER) != 0 {
                    meta = zero_meta();
                    if seagull::rx_parse_dgram(ring, bid, res as u32, meta) {
                        dgrams_rx += 1;
                        let seg_count = seagull_udp::dgram_gro_count(meta);
                        if seg_count > 0 && meta.payload_len > 0 {
                            let large = meta.payload_len > 4096;
                            let raw_tx = seagull::tx_alloc(ring, large);
                            if raw_tx >= 0 {
                                let tx_id = raw_tx as u16;
                                let tx_cap = seagull::tx_capacity(ring, tx_id);
                                var tx_off: u32 = 0;
                                var copy_ok = true;

                                // Walk every UDP_GRO segment in the RX buffer and pack into TX slab.
                                for seg_idx in seg_count {
                                    let rx_off, seg_len = seagull_udp::dgram_gro_segment(meta, seg_idx);
                                    if seg_len == 0 {
                                        continue;
                                    }
                                    if tx_off + seg_len > tx_cap {
                                        copy_ok = false;
                                        break;
                                    }
                                    if seagull::copy_rx_to_tx(ring, bid, rx_off, tx_id, tx_off, seg_len) != seg_len as i32 {
                                        copy_ok = false;
                                        break;
                                    }
                                    tx_off += seg_len;
                                    gro_segs_rx += 1;
                                }

                                // Echo back with UDP_SEGMENT GSO preserving peer, PKTINFO local_ip, and ECN.
                                if copy_ok && tx_off > 0 {
                                    let gso_size: u16 = if seg_count > 1 && meta.gro_size > 0 { meta.gro_size } else { 0 };
                                    let rc_meta = seagull::tx_set_dgram(ring, tx_id, meta.peer, meta.local_ip, meta.ecn, gso_size);
                                    let rc_send = if rc_meta == 0 {
                                        seagull::submit_sendmsg(ring, seagull::RING_MAIN, io_fd, use_fixed, tx_id, tx_off, 0, UD_SEND_BASE + tx_id)
                                    } else {
                                        rc_meta
                                    };
                                    if rc_send == 0 {
                                        inflight_sends += 1;
                                    } else {
                                        seagull::tx_free(ring, tx_id);
                                    }
                                } else {
                                    seagull::tx_free(ring, tx_id);
                                }
                            }
                        }
                    }
                    seagull::rx_recycle(ring, bid);
                } else if (fl & seagull::CQE_F_BUFFER) != 0 {
                    seagull::rx_recycle(ring, bid);
                }

                if !stop && !recv_armed {
                    if seagull::submit_recvmsg(ring, seagull::RING_MAIN, io_fd, use_fixed, true, UD_RECV) == 0 {
                        recv_armed = true;
                    }
                }
            }
        }

        if spec.stall_detector != 0 {
            seagull::stall_leave_turn(spec.stall_detector, spec.shard_id);
        }
    }

    if recv_armed {
        let _ = seagull::submit_cancel(ring, seagull::RING_MAIN, UD_RECV, UD_CANCEL);
        let _ = seagull::ring_submit(ring, seagull::RING_MAIN);
    }

    if use_fixed {
        let _ = seagull::file_unregister(ring, fixed_slot as u32);
    }
    seagull::close_sync(raw_fd);
    seagull::ring_destroy(ring);

    print(
        "shard ", spec.shard_id,
        " stopped: rx_dgrams=", dgrams_rx,
        " rx_gro_segs=", gro_segs_rx,
        " tx_dgrams=", dgrams_tx,
        " echoed_bytes=", bytes_echoed,
        " inflight_sends=", inflight_sends,
    );
}

fn main() {
    let _ = seagull::block_shutdown_signals();
    let sfd = seagull::signalfd_create();

    let ncpu = seagull::cpu_count();
    var num_shards: u32 = if ncpu > 0 { ncpu as u32 } else { 1 };
    if num_shards > MAX_SHARDS {
        num_shards = MAX_SHARDS;
    }

    var cpus: i32[4] = [-1; 4];
    let _ = seagull::placement_cpus(
        seagull::Placement.MaxSpread { count: num_shards as u16 },
        num_shards,
        cpus[..num_shards],
    );

    let mesh = seagull::smp_create(num_shards, 32768);
    assert(mesh != 0);
    let stall = seagull::stall_create(num_shards, 500, false);

    print(
        "seagull udp_quic_echo listening on 0.0.0.0:", LISTEN_PORT,
        " shards=", num_shards,
        " cid_offset=", CID_SHARD_BYTE_OFFSET,
        " mtu=", seagull_udp::DEFAULT_MTU,
    );

    var tids: i64[>..] = [];
    let spec0 = seagull::ShardSpec {
        shard_id:       0,
        num_shards:     num_shards,
        cpu_id:         cpus[0],
        role:           seagull::ShardRole.Symmetric,
        smp_mesh:       mesh,
        stall_detector: stall,
        signal_fd:      sfd,
        policy:         seagull::PollPolicy.Sleep,
    };
    tids.push(thread_spawn(shard_main, spec0, LISTEN_PORT));

    // Wait for shard 0 to bind and attach SO_ATTACH_REUSEPORT_CBPF before spawning peers.
    if qget<bool>() {
        for s in 1..num_shards {
            let spec = seagull::ShardSpec {
                shard_id:       s,
                num_shards:     num_shards,
                cpu_id:         cpus[s],
                role:           seagull::ShardRole.Symmetric,
                smp_mesh:       mesh,
                stall_detector: stall,
                signal_fd:      -1,
                policy:         seagull::PollPolicy.Sleep,
            };
            tids.push(thread_spawn(shard_main, spec, LISTEN_PORT));
        }
    }

    for tid in tids {
        let _ = thread_wait(tid);
    }

    if stall != 0 {
        seagull::stall_destroy(stall);
    }
    seagull::smp_destroy(mesh);
    if sfd >= 0 {
        seagull::close_sync(sfd);
    }
}
