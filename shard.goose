// Multi-shard lifecycle, CPU topology placement, flat thread_fn-safe ShardCtx,
// and SMP shutdown/drain helpers.
namespace seagull;
import std;
import types;
import uring;
import smp;

// Flat fixed-size per-shard specification (passes cleanly to `thread_spawn`).
struct ShardSpec {
    shard_id:       u32        = 0,
    num_shards:     u32        = 1,
    cpu_id:         i32        = -1,
    role:           ShardRole  = ShardRole.Symmetric,
    smp_mesh:       u64        = 0,
    stall_detector: u64        = 0,
    signal_fd:      i32            = -1,
    policy:         PollPolicy     = PollPolicy.Sleep,
    backend:        ReactorBackend = ReactorBackend.Auto,
}

// Flat fixed-size, `thread_fn`-safe per-shard runtime state (zero global root structs).
struct ShardCtx {
    shard_id:          u32        = 0,
    num_shards:        u32        = 1,
    cpu_id:            i32        = -1,
    role:              ShardRole  = ShardRole.Symmetric,
    policy:            PollPolicy = PollPolicy.Sleep,
    ring:              u64        = 0,
    mesh:              u64        = 0,
    stall:             u64        = 0,
    signal_fd:         i32        = -1,
    wake_poll_armed:   bool       = false,
    signal_poll_armed: bool       = false,
    stop_requested:    bool       = false,
    smp_tx:            u64        = 0,
    smp_rx:            u64        = 0,
    uring_enters:      u64        = 0,
    cqes_reaped:       u64        = 0,
}

// Resolve a Glommio-style `Placement` policy into concrete CPU IDs in `out_cpus`.
// Returns the number of populated entries, or < 0 on error.
fn placement_cpus(p: Placement.., shard_count: u32, out_cpus: i32[:]) -> i32 {
    return match p {
        Unbound => resolve_placement(PLACE_UNBOUND, shard_count, out_cpus),
        Fixed &f => {
            if f.cpus.len == 0 {
                resolve_placement(PLACE_FIXED, shard_count, out_cpus)
            } else {
                let want: u32 = if shard_count > 0 { shard_count } else { f.cpus.len as u32 };
                var n: i64 = want;
                if n > out_cpus.len {
                    n = out_cpus.len;
                }
                for i in n {
                    out_cpus[i] = f.cpus[i % f.cpus.len];
                }
                n as i32
            }
        },
        MaxSpread m => {
            let n: u32 = if shard_count > 0 { shard_count } else { m.count };
            resolve_placement(PLACE_MAX_SPREAD, n, out_cpus)
        },
        MaxPack m => {
            let n: u32 = if shard_count > 0 { shard_count } else { m.count };
            resolve_placement(PLACE_MAX_PACK, n, out_cpus)
        },
    };
}

// Pin current shard thread first (NUMA first-touch), create its io_uring rings
// (with `enable_latency_ring = true`), arm `OP_WAKE` on the shard's SMP eventfd
// and optional `OP_SIGNAL` on `signal_fd`, and register with the Stall Detector.
fn shard_ctx_init(spec: ShardSpec, sq_entries: u32, rx_count: u32, rx_size: u32,
                  tx_small: u32, tx_large: u32) -> ShardCtx, bool {
    let _ = pin_thread(spec.cpu_id);

    let ring = ring_create_backend(
        backend_to_u32(spec.backend),
        sq_entries,
        rx_count, rx_size,
        tx_small, 4096,
        tx_large, 65536,
        0, 0,
        64,
        true,
        false,
    );
    if ring == 0 {
        return ShardCtx { .. }, false;
    }

    var ctx = ShardCtx {
        shard_id:          spec.shard_id,
        num_shards:        spec.num_shards,
        cpu_id:            spec.cpu_id,
        role:              spec.role,
        policy:            spec.policy,
        ring:              ring,
        mesh:              spec.smp_mesh,
        stall:             spec.stall_detector,
        signal_fd:         spec.signal_fd,
        wake_poll_armed:   false,
        signal_poll_armed: false,
        stop_requested:    false,
        smp_tx:            0,
        smp_rx:            0,
        uring_enters:      0,
        cqes_reaped:       0,
    };

    if ctx.mesh != 0 {
        let efd = smp_eventfd(ctx.mesh, ctx.shard_id);
        if efd >= 0 {
            if submit_poll_add(ctx.ring, RING_MAIN, efd, POLLIN, false, pack_ud(0, OP_WAKE, 0)) == 0 {
                ctx.wake_poll_armed = true;
            }
        }
    }
    if ctx.signal_fd >= 0 {
        if submit_poll_add(ctx.ring, RING_MAIN, ctx.signal_fd, POLLIN, false, pack_ud(0, OP_SIGNAL, 0)) == 0 {
            ctx.signal_poll_armed = true;
        }
    }
    if ctx.stall != 0 {
        stall_register_shard(ctx.stall, ctx.shard_id);
    }

    return ctx, true;
}

// Cleanly leave the Stall Detector turn and destroy the shard's io_uring ring.
fn shard_ctx_destroy(ctx: ShardCtx&) {
    if ctx.stall != 0 {
        stall_leave_turn(ctx.stall, ctx.shard_id);
    }
    if ctx.ring != 0 {
        let _ = ring_submit(ctx.ring, RING_MAIN);
        ring_destroy(ctx.ring);
        ctx.ring = 0;
    }
    ctx.wake_poll_armed = false;
    ctx.signal_poll_armed = false;
}

// Drain all inbound peer SPSC rings and the alien MPSC ring into `out`,
// updating `ctx.smp_rx` and setting `ctx.stop_requested = true` on `ShardMsg.Shutdown`.
fn shard_ctx_drain_smp(ctx: ShardCtx&, scratch: u8[:], out: ShardMsg..[>..]&) -> i32 {
    if ctx.mesh == 0 {
        return 0;
    }
    let start_len = out.len;
    let n = smp_drain_all(ctx.mesh, ctx.shard_id, ctx.num_shards, scratch, out);
    if n > 0 {
        ctx.smp_rx += n as u64;
        var idx: i64 = 0;
        for m in out {
            if idx >= start_len {
                match m {
                    Shutdown => { ctx.stop_requested = true; },
                    _ => {},
                }
            }
            idx += 1;
        }
    }
    return n;
}

// Wait for at least one CQE on `RING_MAIN` (up to `timeout_ns`) using Seastar's
// `smp_prepare_sleep` Dekker check before parking. Clears the stall heartbeat
// while parked, drains the SMP eventfd and re-arms `OP_WAKE` on wake, handles
// `OP_SIGNAL`, and updates `ctx.uring_enters` / `ctx.cqes_reaped`.
fn shard_ctx_wait(ctx: ShardCtx&, timeout_ns: u64,
                  ud: u64[:], res: i32[:], fl: u32[:], bid: u16[:]) -> i32 {
    if ctx.ring == 0 {
        return -22;
    }

    if ctx.mesh != 0 && !ctx.wake_poll_armed {
        let efd = smp_eventfd(ctx.mesh, ctx.shard_id);
        if efd >= 0 {
            if submit_poll_add(ctx.ring, RING_MAIN, efd, POLLIN, false, pack_ud(0, OP_WAKE, 0)) == 0 {
                ctx.wake_poll_armed = true;
            }
        }
    }

    if ctx.mesh != 0 {
        if !smp_prepare_sleep(ctx.mesh, ctx.shard_id) {
            let _ = ring_submit(ctx.ring, RING_MAIN);
            return 0;
        }
    }

    if ctx.stall != 0 {
        stall_leave_turn(ctx.stall, ctx.shard_id);
    }

    ctx.uring_enters += 1;
    let got = ring_submit_and_wait(ctx.ring, RING_MAIN, 1, timeout_ns, ud, res, fl, bid);

    if ctx.mesh != 0 {
        smp_mark_awake(ctx.mesh, ctx.shard_id);
    }
    if ctx.stall != 0 {
        stall_enter_turn(ctx.stall, ctx.shard_id, now_ns(), 0, 0);
    }

    if got > 0 {
        ctx.cqes_reaped += got as u64;
        for i in got {
            let kind = ud_kind(ud[i]);
            if kind == OP_WAKE {
                ctx.wake_poll_armed = false;
                if ctx.mesh != 0 {
                    let _ = smp_drain_eventfd(ctx.mesh, ctx.shard_id);
                    let efd = smp_eventfd(ctx.mesh, ctx.shard_id);
                    if efd >= 0 {
                        if submit_poll_add(ctx.ring, RING_MAIN, efd, POLLIN, false, pack_ud(0, OP_WAKE, 0)) == 0 {
                            ctx.wake_poll_armed = true;
                        }
                    }
                }
            } else if kind == OP_SIGNAL {
                ctx.signal_poll_armed = false;
                if ctx.signal_fd >= 0 && signalfd_drain(ctx.signal_fd) > 0 {
                    ctx.stop_requested = true;
                }
            }
        }
    }

    return got;
}

// Broadcast `ShardMsg.Shutdown` to every peer shard != `src_shard` with immediate wakeup.
fn shard_broadcast_shutdown(mesh: u64, src_shard: u32, num_shards: u32) {
    if mesh == 0 {
        return;
    }
    let msg: ShardMsg.. = ShardMsg.Shutdown;
    for dst in num_shards {
        if dst != src_shard {
            let _ = smp_send_one(mesh, src_shard, dst, msg, true);
        }
    }
}
