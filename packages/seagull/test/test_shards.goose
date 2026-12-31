// End-to-end multi-shard thread_fn test:
// Spawns 4 CPU-pinned shards (Placement.MaxSpread { count: 4 }) sharing an
// smp_create(4, 32768) mesh and stall_create(4, 200, false) Stall Detector.
// Each shard initializes its own io_uring ring via shard_ctx_init, exchanges
// variable-mode ShardMsg.AppPacket batches with all 3 peers over the lock-free
// N x N SPSC mesh, wakes via real io_uring eventfd polls in shard_ctx_wait,
// receives a main-thread alien_send_one message on shard 0, coordinates
// completion, broadcasts Shutdown, and exits with zero stalls.
import std;
import seagull from "..";
import seagull.shard;

const NUM_SHARDS:       u32 = 4;
const MSGS_PER_PEER:    u32 = 3;
const EXPECTED_PEER_RX: u32 = (NUM_SHARDS - 1) * MSGS_PER_PEER;
const TAG_PEER_DONE:    u16 = 8888;
const TAG_ALIEN:        u16 = 9999;
const WAIT_TIMEOUT_NS:  u64 = 50_000_000; // 50 ms poll wake timeout

thread_fn shard_worker(spec: seagull::ShardSpec) {
    var ctx, ok = seagull::shard_ctx_init(spec, 64, 16, 1024, 16, 4);
    assert(ok);
    assert(ctx.ring != 0);

    // Send a variable-mode ShardMsg.AppPacket batch to each of the 3 peers.
    for dst in spec.num_shards {
        if dst == spec.shard_id {
            continue;
        }
        var batch: seagull::ShardMsg..[>..] = [];
        for seq in MSGS_PER_PEER {
            batch.push(seagull::ShardMsg.AppPacket {
                tag:     (spec.shard_id * 10 + dst) as u16,
                conn_id: seq,
                data:    "shard-ping",
            });
        }
        let rc = seagull::smp_send_batch(spec.smp_mesh, spec.shard_id, dst, batch, true);
        assert(rc == 0);
        ctx.smp_tx += MSGS_PER_PEER;
    }

    var scratch: u8[16384] = [0; 16384];
    var inbox:   seagull::ShardMsg..[>..] = [];
    var ud_buf:  u64[64] = [0; 64];
    var res_buf: i32[64] = [0; 64];
    var fl_buf:  u32[64] = [0; 64];
    var bid_buf: u16[64] = [0; 64];

    var peer_rx:     u32  = 0;
    var alien_rx:    u32  = 0;
    var peers_ready: u32  = 0;
    var sent_ready:  bool = false;

    let t0 = seagull::now_ns();
    while !ctx.stop_requested {
        inbox.clear();
        let n = seagull::shard_ctx_drain_smp(ctx, scratch[..], inbox);
        assert(n >= 0);

        if n > 0 {
            for m in inbox {
                match m {
                    AppPacket &p => {
                        if p.tag == TAG_ALIEN {
                            assert(spec.shard_id == 0);
                            assert(p.conn_id == 42);
                            assert(p.data[..] == "alien-hello");
                            alien_rx += 1;
                        } else if p.tag == TAG_PEER_DONE {
                            assert(spec.shard_id == 0);
                            assert(p.conn_id > 0 && p.conn_id < NUM_SHARDS);
                            assert(p.data[..] == "ready");
                            peers_ready += 1;
                        } else {
                            let dst = (p.tag % 10) as u32;
                            let src = (p.tag / 10) as u32;
                            assert(dst == spec.shard_id);
                            assert(src < NUM_SHARDS && src != spec.shard_id);
                            assert(p.conn_id < MSGS_PER_PEER);
                            assert(p.data[..] == "shard-ping");
                            peer_rx += 1;
                        }
                    },
                    Shutdown => {},
                    _ => { assert(false); },
                }
            }
        }

        if spec.shard_id != 0 {
            if !sent_ready && peer_rx == EXPECTED_PEER_RX {
                let ready: seagull::ShardMsg.. = seagull::ShardMsg.AppPacket {
                    tag:     TAG_PEER_DONE,
                    conn_id: spec.shard_id,
                    data:    "ready",
                };
                assert(seagull::smp_send_one(spec.smp_mesh, spec.shard_id, 0, ready, true) == 0);
                ctx.smp_tx += 1;
                sent_ready = true;
            }
        } else {
            if peer_rx == EXPECTED_PEER_RX && alien_rx == 1 && peers_ready == NUM_SHARDS - 1 {
                seagull::shard_broadcast_shutdown(spec.smp_mesh, spec.shard_id, spec.num_shards);
                ctx.smp_tx += spec.num_shards - 1;
                ctx.stop_requested = true;
            }
        }

        if !ctx.stop_requested {
            let _ = seagull::shard_ctx_wait(
                ctx, WAIT_TIMEOUT_NS,
                ud_buf[..], res_buf[..], fl_buf[..], bid_buf[..],
            );
        }

        assert(seagull::now_ns() - t0 < 10_000_000_000);
    }

    assert(peer_rx == EXPECTED_PEER_RX);
    if spec.shard_id == 0 {
        assert(alien_rx == 1);
        assert(peers_ready == NUM_SHARDS - 1);
        assert(ctx.smp_rx == EXPECTED_PEER_RX + 1 + (NUM_SHARDS - 1));
    } else {
        assert(sent_ready);
        assert(ctx.smp_rx == EXPECTED_PEER_RX + 1);
    }

    seagull::shard_ctx_destroy(ctx);
    assert(ctx.ring == 0);
}

fn main() {
    print("Running seagull 4-shard multi-threaded SMP + Stall Detector test...");

    var cpus: i32[4] = [-1; 4];
    let placed = seagull::placement_cpus(seagull::Placement.MaxSpread { count: 4 }, NUM_SHARDS, cpus[..]);
    assert(placed == NUM_SHARDS as i32);

    let mesh = seagull::smp_create(NUM_SHARDS, 32768);
    assert(mesh != 0);

    let stall = seagull::stall_create(NUM_SHARDS, 200, false);
    assert(stall != 0);

    var tids: i64[>..] = [];
    for s in NUM_SHARDS {
        let spec = seagull::ShardSpec {
            shard_id:       s,
            num_shards:     NUM_SHARDS,
            cpu_id:         cpus[s],
            role:           seagull::ShardRole.Symmetric,
            smp_mesh:       mesh,
            stall_detector: stall,
            signal_fd:      -1,
            policy:         seagull::PollPolicy.Sleep,
        };
        tids.push(thread_spawn(shard_worker, spec));
    }

    // Main thread injects an alien message into shard 0 over the MPSC alien bridge.
    let alien_msg: seagull::ShardMsg.. = seagull::ShardMsg.AppPacket {
        tag:     TAG_ALIEN,
        conn_id: 42,
        data:    "alien-hello",
    };
    assert(seagull::alien_send_one(mesh, 0, alien_msg) == 0);

    for tid in tids {
        assert(thread_wait(tid));
    }

    for s in NUM_SHARDS {
        assert(seagull::stall_count(stall, s) == 0);
    }

    seagull::stall_destroy(stall);
    seagull::smp_destroy(mesh);
    print("ALL SHARD TESTS PASSED");
}
