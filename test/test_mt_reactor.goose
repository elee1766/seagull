// Multi-core in-process thread_fn full reactor test:
// Spawns NUM_SHARDS CPU-pinned Goose `thread_fn` shards inside ONE process.
// Every shard initializes a complete independent seagull io_uring reactor
// (Goose-owned zero-copy RX/TX/DMA arenas, flat Conn[2048], TimerWheel, CFS
// SchedGroups, SO_REUSEPORT listener with multishot OP_ACCEPT, multishot
// TCP OP_RECV, zero-copy rx_slice->tx_slice echo coroutines, concurrent
// outbound clients, and cross-shard SMP ping-pong).
import std;
import seagull from "..";
import seagull.tcp;

const NUM_SHARDS:       u32 = 4;
const CLIENTS_PER_SHARD: u32 = 4;
const ROUNDS_PER_CLIENT: u32 = 4;
const PAYLOAD_LEN:       i64 = 4096;
const IO_TIMEOUT_MS:     u32 = 10000;
const SMP_TAG_PING:      u16 = 1;
const SMP_TAG_DONE:      u16 = 2;

const MAX_SLOTS: i64 = 64;
const KIND_NONE: u8  = 0;
const KIND_SRV:  u8  = 1;
const KIND_CLI:  u8  = 2;

// All per-shard globals are 100% flat so Goose `thread_fn` gives each shard
// its own isolated thread-local copy!
var g_shard_id:      u32  = 0;
var g_listen_fd:     i32  = -1;
var g_listen_port:   u16  = 0;
var g_mesh:          u64  = 0;
var g_cli_done:      u32  = 0;
var g_cli_ok:        u32  = 0;
var g_srv_echoed:    u64  = 0;
var g_smp_pings_rx:  u32  = 0;
var g_done_signals:  u32  = 0;
var g_sent_done:     bool = false;
var g_echo_group:    u8   = 0;

var g_slot_kind:  u8[64]  = [0; 64];
var g_slot_cid:   u32[64] = [0xFFFFFFFF; 64];
var g_slot_state: u8[64]  = [0; 64];
var g_slot_round: u32[64] = [0; 64];
var g_slot_cidx:  u32[64] = [0; 64];
var g_slot_tx_id: u16[64] = [0; 64];
var g_slot_sent:  u32[64] = [0; 64];
var g_slot_rx:    u32[64] = [0; 64];
var g_slot_total: u32[64] = [0; 64];

// Per-client expected payload verification scratch (flat per shard).
var g_cli_tx_buf: u8[16384] = [0; 16384]; // 4 clients * 4096 B

inline fn pattern_byte(shard: u32, cidx: u32, round: u32, pos: i64) -> u8 {
    return ((shard * 53 + cidx * 97 + round * 31 + pos * 17 + 7) & 0xFF) as u8;
}

inline fn fill_tx_from_rx(rx_id: u16, tx_id: u16, n: u32) -> bool {
    let src = seagull::rx_slice(rx_id, 0, n);
    let dst = seagull::tx_slice(tx_id);
    if src.len < n || dst.len < n {
        return false;
    }
    dst[..n].copy_from(src[..n]);
    return true;
}

inline fn verify_rx_slice(rx_id: u16, len: u32, shard: u32, cidx: u32, round: u32, already: u32) -> bool {
    let src = seagull::rx_slice(rx_id, 0, len);
    if src.len < len {
        return false;
    }
    for i in len {
        let want = pattern_byte(shard, cidx, round, (already as i64) + i);
        if src[i] != want {
            return false;
        }
    }
    return true;
}

inline fn fill_cli_tx_slot(tx_id: u16, shard: u32, cidx: u32, round: u32) -> bool {
    let dst = seagull::tx_slice(tx_id);
    if dst.len < PAYLOAD_LEN {
        return false;
    }
    for i in PAYLOAD_LEN {
        dst[i] = pattern_byte(shard, cidx, round, i);
    }
    return true;
}

fn mt_on_accept(fd: i32, more: bool) {
    if fd >= 0 {
        let _ = seagull::tcp_configure_accepted(fd);
        let slot = seagull::task_alloc(g_echo_group);
        assert(slot < MAX_SLOTS);
        let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(0));
        assert(cid != seagull::CONN_NONE);
        seagull::task_attach_conn(slot, cid);
        g_slot_kind[slot] = KIND_SRV;
        g_slot_cid[slot] = cid;
        g_slot_state[slot] = 0; // waiting for recv
        g_slot_tx_id[slot] = 0;
        g_slot_sent[slot] = 0;
        g_slot_total[slot] = 0;
        seagull::task_wake(slot, seagull::Event.Started);
    }
    if !more && !seagull::reactor_should_stop() && g_listen_fd >= 0 {
        let _ = seagull_tcp::tcp_arm_accept(g_listen_fd, false, true);
    }
}

// Flat state-machine step driving both server echo tasks and client tasks
// across multishot Wait.Recv + zero-copy rx_slice/tx_slice + Wait.Send!
fn mt_on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= MAX_SLOTS {
        return seagull::Wait.Yield, false;
    }
    let kind = g_slot_kind[slot];
    if kind == KIND_SRV {
        let cid = g_slot_cid[slot];
        let c .= seagull::conns[cid];
        let st = g_slot_state[slot];
        if st == 0 {
            // Start or ready for next multishot recv
            g_slot_state[slot] = 1;
            return seagull::Wait.Recv { fd: c.fd, fixed: c.fixed, timeout_ms: IO_TIMEOUT_MS }, true;
        }
        if st == 1 {
            // Received chunk -> zero-copy into tx_slice -> send
            match ev {
                Received r => {
                    if r.len == 0 {
                        g_slot_kind[slot] = KIND_NONE;
                        return seagull::Wait.Yield, false;
                    }
                    let raw_tx = seagull_tcp::tx_alloc_best(c.ring, r.len > 4096);
                    if raw_tx < 0 {
                        seagull::rx_recycle(c.ring, r.rx_id);
                        seagull::shard_metrics.rx_recycled += 1;
                        g_slot_kind[slot] = KIND_NONE;
                        return seagull::Wait.Yield, false;
                    }
                    let tx_id = raw_tx as u16;
                    let ok = fill_tx_from_rx(r.rx_id, tx_id, r.len);
                    seagull::rx_recycle(c.ring, r.rx_id);
                    seagull::shard_metrics.rx_recycled += 1;
                    if !ok {
                        seagull::tx_free(c.ring, tx_id);
                        g_slot_kind[slot] = KIND_NONE;
                        return seagull::Wait.Yield, false;
                    }
                    seagull::conn_park_tx(c, tx_id);
                    g_slot_tx_id[slot] = tx_id;
                    g_slot_sent[slot] = 0;
                    g_slot_total[slot] = r.len;
                    g_slot_state[slot] = 2;
                    return seagull::Wait.Send {
                        fd: c.fd, fixed: c.fixed, tx_id: tx_id,
                        offset: 0, len: r.len, flags: 0, timeout_ms: IO_TIMEOUT_MS,
                    }, true;
                },
                _ => {
                    g_slot_kind[slot] = KIND_NONE;
                    return seagull::Wait.Yield, false;
                },
            }
        }
        if st == 2 {
            match ev {
                Sent s => {
                    if s.len == 0 {
                        seagull::conn_clear_tx(c);
                        g_slot_kind[slot] = KIND_NONE;
                        return seagull::Wait.Yield, false;
                    }
                    g_slot_sent[slot] += s.len;
                    g_srv_echoed += s.len;
                    if g_slot_sent[slot] < g_slot_total[slot] {
                        let rem = g_slot_total[slot] - g_slot_sent[slot];
                        return seagull::Wait.Send {
                            fd: c.fd, fixed: c.fixed, tx_id: g_slot_tx_id[slot],
                            offset: g_slot_sent[slot], len: rem, flags: 0, timeout_ms: IO_TIMEOUT_MS,
                        }, true;
                    }
                    seagull::conn_clear_tx(c);
                    g_slot_state[slot] = 1;
                    return seagull::Wait.Recv { fd: c.fd, fixed: c.fixed, timeout_ms: IO_TIMEOUT_MS }, true;
                },
                _ => {
                    seagull::conn_clear_tx(c);
                    g_slot_kind[slot] = KIND_NONE;
                    return seagull::Wait.Yield, false;
                },
            }
        }
    }

    if kind == KIND_CLI {
        let st = g_slot_state[slot];
        if st == 0 {
            // Async connect
            let addr = seagull::addr_loopback_v4(g_listen_port);
            let fd = seagull::tcp_socket_raw(seagull::addr_family(addr));
            assert(fd >= 0);
            let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(g_listen_port));
            assert(cid != seagull::CONN_NONE);
            seagull::task_attach_conn(slot, cid);
            g_slot_cid[slot] = cid;
            g_slot_state[slot] = 1;
            return seagull::Wait.Connect {
                fd: fd, fixed: false, addr: seagull::addr_loopback_v4(g_listen_port),
                timeout_ms: IO_TIMEOUT_MS,
            }, true;
        }
        let cid = g_slot_cid[slot];
        let c .= seagull::conns[cid];
        if st == 1 {
            // Connected -> start round 0 send
            match ev {
                Connected => {},
                _ => {
                    assert(false);
                },
            }
            let raw_tx = seagull_tcp::tx_alloc_best(c.ring, false);
            assert(raw_tx >= 0);
            let tx_id = raw_tx as u16;
            assert(fill_cli_tx_slot(tx_id, g_shard_id, g_slot_cidx[slot], g_slot_round[slot]));
            seagull::conn_park_tx(c, tx_id);
            g_slot_tx_id[slot] = tx_id;
            g_slot_sent[slot] = 0;
            g_slot_total[slot] = PAYLOAD_LEN as u32;
            g_slot_state[slot] = 2;
            return seagull::Wait.Send {
                fd: c.fd, fixed: c.fixed, tx_id: tx_id,
                offset: 0, len: PAYLOAD_LEN as u32, flags: 0, timeout_ms: IO_TIMEOUT_MS,
            }, true;
        }
        if st == 2 {
            // Sending client payload
            match ev {
                Sent s => {
                    assert(s.len > 0);
                    g_slot_sent[slot] += s.len;
                    if g_slot_sent[slot] < g_slot_total[slot] {
                        let rem = g_slot_total[slot] - g_slot_sent[slot];
                        return seagull::Wait.Send {
                            fd: c.fd, fixed: c.fixed, tx_id: g_slot_tx_id[slot],
                            offset: g_slot_sent[slot], len: rem, flags: 0, timeout_ms: IO_TIMEOUT_MS,
                        }, true;
                    }
                    seagull::conn_clear_tx(c);
                    g_slot_rx[slot] = 0;
                    g_slot_state[slot] = 3;
                    return seagull::Wait.Recv { fd: c.fd, fixed: c.fixed, timeout_ms: IO_TIMEOUT_MS }, true;
                },
                _ => { assert(false); },
            }
        }
        if st == 3 {
            // Receiving echoed bytes & verifying zero-copy directly from rx_slice
            match ev {
                Received r => {
                    assert(r.len > 0);
                    assert(verify_rx_slice(r.rx_id, r.len, g_shard_id, g_slot_cidx[slot], g_slot_round[slot], g_slot_rx[slot]));
                    seagull::rx_recycle(c.ring, r.rx_id);
                    seagull::shard_metrics.rx_recycled += 1;
                    g_slot_rx[slot] += r.len;
                    if g_slot_rx[slot] < PAYLOAD_LEN as u32 {
                        return seagull::Wait.Recv { fd: c.fd, fixed: c.fixed, timeout_ms: IO_TIMEOUT_MS }, true;
                    }
                    g_slot_round[slot] += 1;
                    if g_slot_round[slot] < ROUNDS_PER_CLIENT {
                        let raw_tx = seagull_tcp::tx_alloc_best(c.ring, false);
                        assert(raw_tx >= 0);
                        let tx_id = raw_tx as u16;
                        assert(fill_cli_tx_slot(tx_id, g_shard_id, g_slot_cidx[slot], g_slot_round[slot]));
                        seagull::conn_park_tx(c, tx_id);
                        g_slot_tx_id[slot] = tx_id;
                        g_slot_sent[slot] = 0;
                        g_slot_total[slot] = PAYLOAD_LEN as u32;
                        g_slot_state[slot] = 2;
                        return seagull::Wait.Send {
                            fd: c.fd, fixed: c.fixed, tx_id: tx_id,
                            offset: 0, len: PAYLOAD_LEN as u32, flags: 0, timeout_ms: IO_TIMEOUT_MS,
                        }, true;
                    }
                    g_cli_ok += 1;
                    g_cli_done += 1;
                    g_slot_kind[slot] = KIND_NONE;
                    return seagull::Wait.Yield, false;
                },
                _ => { assert(false); },
            }
        }
    }

    return seagull::Wait.Yield, false;
}

fn mt_on_smp() {
    if g_mesh == 0 { return; }
    var scratch: u8[4096] = [0; 4096];
    var msgs: seagull::ShardMsg..[>..] = [];
    let n = seagull::smp_drain_all(g_mesh, g_shard_id, NUM_SHARDS, scratch[..], msgs);
    if n <= 0 { return; }
    for m in msgs {
        match m {
            AppPacket p => {
                if p.tag == SMP_TAG_PING {
                    g_smp_pings_rx += 1;
                } else if p.tag == SMP_TAG_DONE {
                    g_done_signals += 1;
                    if g_done_signals >= NUM_SHARDS && seagull::conn_active_count() == 0 {
                        seagull::reactor_request_stop();
                    }
                }
            },
            _ => {},
        }
    }
}

struct ShardArgs {
    shard_id: u32,
    cpu_id:   i32,
    port:     u16,
    mesh:     u64,
}

thread_fn shard_worker(a: ShardArgs) {
    g_shard_id = a.shard_id;
    g_listen_port = a.port;
    g_mesh = a.mesh;
    g_cli_done = 0;
    g_cli_ok = 0;
    g_srv_echoed = 0;
    g_smp_pings_rx = 0;
    g_done_signals = 0;
    g_sent_done = false;

    let _ = seagull::pin_thread(a.cpu_id);

    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 256;
    cfg.rx_count = 64;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 64;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 4;
    cfg.tx_large_size = 16384;
    cfg.dma_count = 2;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 128;
    cfg.enable_latency_ring = true;
    cfg.enable_poll_ring = false;
    cfg.shard_id = a.shard_id;
    cfg.num_shards = NUM_SHARDS;
    cfg.smp_mesh = a.mesh;

    assert(seagull::reactor_init(cfg));
    g_echo_group = seagull::sched_create_group(1000, seagull::Latency.Matters { budget_us: 250 });

    // Every shard binds its own SO_REUSEPORT listener on the shared port with multishot accept!
    g_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(a.port), 128, true, false);
    assert(g_listen_fd >= 0);
    assert(seagull_tcp::tcp_arm_accept(g_listen_fd, false, true) == 0);

    // Send cross-shard SMP ping to all other shards.
    for dst in NUM_SHARDS {
        if dst != a.shard_id {
            let ping: seagull::ShardMsg.. = seagull::ShardMsg.AppPacket {
                tag: SMP_TAG_PING,
                conn_id: a.shard_id,
                data: [],
            };
            assert(seagull::smp_send_one(a.mesh, a.shard_id, dst, ping, true) == 0);
        }
    }

    // Spawn CLIENTS_PER_SHARD concurrent client tasks on this shard.
    for ci in CLIENTS_PER_SHARD {
        let slot = seagull::task_alloc(0);
        assert(slot < MAX_SLOTS);
        g_slot_kind[slot] = KIND_CLI;
        g_slot_cid[slot] = seagull::CONN_NONE;
        g_slot_state[slot] = 0;
        g_slot_round[slot] = 0;
        g_slot_cidx[slot] = ci;
        seagull::task_wake(slot, seagull::Event.Started);
    }

    let deadline = seagull::now_ns() + 15_000_000_000;
    loop {
        let _ = seagull::reactor_poll_once(true, mt_on_accept, mt_on_step, mt_on_smp);
        if g_cli_done >= CLIENTS_PER_SHARD && g_smp_pings_rx >= NUM_SHARDS - 1 && !g_sent_done {
            g_sent_done = true;
            for dst in NUM_SHARDS {
                let done_msg: seagull::ShardMsg.. = seagull::ShardMsg.AppPacket {
                    tag: SMP_TAG_DONE,
                    conn_id: a.shard_id,
                    data: [],
                };
                assert(seagull::smp_send_one(a.mesh, a.shard_id, dst, done_msg, true) == 0);
            }
        }
        // Wait until all shards finished their clients AND all server connections drained cleanly.
        if g_done_signals >= NUM_SHARDS && seagull::conn_active_count() == 0 {
            break;
        }
        assert(seagull::now_ns() < deadline);
    }
    let _ = seagull::reactor_poll_once(false, mt_on_accept, mt_on_step, mt_on_smp);

    let ring = seagull::reactor.ring;
    assert(seagull::tx_small_in_use(ring) == 0);
    assert(seagull::tx_large_in_use(ring) == 0);
    assert(seagull::conn_active_count() == 0);
    assert(seagull::rx_queue_active_count() == 0);
    assert(seagull::timer_active_count() == 0);

    let enters = seagull::shard_metrics.uring_enters;
    seagull::close_sync(g_listen_fd);
    seagull::reactor_shutdown();

    // Report per-shard summary back to coordinator slot NUM_SHARDS via lock-free SPSC ring.
    let snap: seagull::ShardMsg.. = seagull::ShardMsg.MetricsSnap {
        req_id: g_cli_ok,
        shard: a.shard_id as u16,
        conns: g_smp_pings_rx,
        rx_in_use: 0,
        tx_in_use: 0,
        stalls: 0,
        cqes: g_srv_echoed,
        smp_rx: enters,
    };
    assert(seagull::smp_send_one(a.mesh, a.shard_id, NUM_SHARDS, snap, false) == 0);
}

fn main() {
    print("Running 4-shard in-process thread_fn full io_uring reactor test...");

    // Reserve an ephemeral loopback port with SO_REUSEPORT so all 4 shards can bind it.
    let probe_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(0), 16, true, false);
    assert(probe_fd >= 0);
    let port = seagull::sock_local_port(probe_fd);
    assert(port > 0);
    seagull::close_sync(probe_fd);

    var cpus: i32[64] = [-1; 64];
    let _ = seagull::resolve_placement(seagull::PLACE_MAX_SPREAD, NUM_SHARDS, cpus[..NUM_SHARDS]);

    let mesh = seagull::smp_create(NUM_SHARDS + 1, 65536);
    assert(mesh != 0);

    let t0 = seagull::now_ns();
    let h0 = thread_spawn(shard_worker, ShardArgs { shard_id: 0, cpu_id: cpus[0], port: port as u16, mesh: mesh });
    let h1 = thread_spawn(shard_worker, ShardArgs { shard_id: 1, cpu_id: cpus[1], port: port as u16, mesh: mesh });
    let h2 = thread_spawn(shard_worker, ShardArgs { shard_id: 2, cpu_id: cpus[2], port: port as u16, mesh: mesh });
    let h3 = thread_spawn(shard_worker, ShardArgs { shard_id: 3, cpu_id: cpus[3], port: port as u16, mesh: mesh });

    thread_wait(h0);
    thread_wait(h1);
    thread_wait(h2);
    thread_wait(h3);
    let elapsed_ms = (seagull::now_ns() - t0) / 1_000_000;

    var scratch: u8[4096] = [0; 4096];
    var snaps: seagull::ShardMsg..[>..] = [];
    let got = seagull::smp_drain_all(mesh, NUM_SHARDS, NUM_SHARDS, scratch[..], snaps);
    seagull::smp_destroy(mesh);

    assert(got == NUM_SHARDS as i32);
    var total_cli: u32 = 0;
    var total_echoed: u64 = 0;
    var echoed_per: u64[4] = [0; 4];
    for m in snaps {
        match m {
            MetricsSnap s => {
                total_cli += s.req_id;
                total_echoed += s.cqes;
                assert(s.conns == NUM_SHARDS - 1);
                if s.shard < 4 { echoed_per[s.shard] = s.cqes; }
            },
            _ => { assert(false); },
        }
    }

    let want_bytes: u64 = (NUM_SHARDS as u64) * CLIENTS_PER_SHARD * ROUNDS_PER_CLIENT * (PAYLOAD_LEN as u64);
    assert(total_cli == NUM_SHARDS * CLIENTS_PER_SHARD);
    assert(total_echoed == want_bytes);

    print("  [ok] shard 0 echoed=", echoed_per[0], " B, shard 1 echoed=", echoed_per[1],
          " B, shard 2 echoed=", echoed_per[2], " B, shard 3 echoed=", echoed_per[3], " B");
    print("ALL 4-SHARD IN-PROCESS THREAD_FN REACTOR TESTS PASSED (", total_cli,
          " concurrent conns, ", total_echoed, " bytes echoed in ", elapsed_ms, " ms)");
}
