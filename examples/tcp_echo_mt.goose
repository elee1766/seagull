// Multi-core in-process thread_fn SO_REUSEPORT TCP echo server.
// Spawns N CPU-pinned Goose `thread_fn` shards inside ONE process, each running
// an independent seagull io_uring reactor with Goose-owned zero-copy RX/TX arenas,
// multishot OP_ACCEPT, and multishot OP_RECV.
//
// Usage:
//   ./tcp_echo_mt --port PORT --shards N
import std;
import os;
import seagull from "..";
import seagull.tcp;

const IO_TIMEOUT_MS: u32 = 30000;
const MAX_SLOTS:     i64 = 512;

var g_listen_fd:  i32      = -1;
var g_echo_group: u8       = 0;
var g_slot_live:  u8[512]  = [0; 512];
var g_slot_cid:   u32[512] = [0xFFFFFFFF; 512];
var g_slot_state: u8[512]  = [0; 512];
var g_slot_tx_id: u16[512] = [0; 512];
var g_slot_sent:  u32[512] = [0; 512];
var g_slot_total: u32[512] = [0; 512];

inline fn copy_rx_to_tx_zc(rx_id: u16, tx_id: u16, n: u32) -> bool {
    let src = seagull::rx_slice(rx_id, 0, n);
    let dst = seagull::tx_slice(tx_id);
    if src.len < n || dst.len < n {
        return false;
    }
    dst[..n].copy_from(src[..n]);
    return true;
}

fn mt_on_accept(fd: i32, more: bool) {
    if fd >= 0 {
        let _ = seagull::tcp_configure_accepted(fd);
        let slot = seagull::task_alloc(g_echo_group);
        if slot >= MAX_SLOTS {
            seagull::task_release(slot);
            seagull::close_sync(fd);
        } else {
            let cid = seagull::conn_alloc(fd, false, seagull::addr_any_v4(0));
            if cid == seagull::CONN_NONE {
                seagull::task_release(slot);
                seagull::close_sync(fd);
            } else {
                seagull::task_attach_conn(slot, cid);
                g_slot_live[slot] = 1;
                g_slot_cid[slot] = cid;
                g_slot_state[slot] = 0;
                seagull::task_wake(slot, seagull::Event.Started);
            }
        }
    }
    if !more && !seagull::reactor_should_stop() && g_listen_fd >= 0 {
        let _ = seagull_tcp::tcp_arm_accept(g_listen_fd, false, true);
    }
}

fn mt_on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= MAX_SLOTS || g_slot_live[slot] == 0 {
        return seagull::Wait.Yield, false;
    }
    let cid = g_slot_cid[slot];
    let c .= seagull::conns[cid];
    let st = g_slot_state[slot];
    if st == 0 {
        g_slot_state[slot] = 1;
        return seagull::Wait.Recv { fd: c.fd, fixed: c.fixed, timeout_ms: IO_TIMEOUT_MS }, true;
    }
    if st == 1 {
        match ev {
            Received r => {
                if r.len == 0 {
                    g_slot_live[slot] = 0;
                    return seagull::Wait.Yield, false;
                }
                let raw_tx = seagull_tcp::tx_alloc_best(c.ring, r.len > 4096);
                if raw_tx < 0 {
                    seagull::rx_recycle(c.ring, r.rx_id);
                    seagull::shard_metrics.rx_recycled += 1;
                    g_slot_live[slot] = 0;
                    return seagull::Wait.Yield, false;
                }
                let tx_id = raw_tx as u16;
                let ok = copy_rx_to_tx_zc(r.rx_id, tx_id, r.len);
                seagull::rx_recycle(c.ring, r.rx_id);
                seagull::shard_metrics.rx_recycled += 1;
                if !ok {
                    seagull::tx_free(c.ring, tx_id);
                    g_slot_live[slot] = 0;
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
                g_slot_live[slot] = 0;
                return seagull::Wait.Yield, false;
            },
        }
    }
    if st == 2 {
        match ev {
            Sent s => {
                if s.len == 0 {
                    seagull::conn_clear_tx(c);
                    g_slot_live[slot] = 0;
                    return seagull::Wait.Yield, false;
                }
                g_slot_sent[slot] += s.len;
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
                g_slot_live[slot] = 0;
                return seagull::Wait.Yield, false;
            },
        }
    }
    g_slot_live[slot] = 0;
    return seagull::Wait.Yield, false;
}

fn mt_on_smp() {}

struct ShardCfg {
    shard_id:   u32,
    num_shards: u32,
    cpu_id:     i32,
    port:       u16,
}

thread_fn shard_loop(a: ShardCfg) {
    let _ = seagull::pin_thread(a.cpu_id);

    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 512;
    cfg.rx_count = 256;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 256;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 16;
    cfg.tx_large_size = 65536;
    cfg.dma_count = 2;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 512;
    cfg.enable_latency_ring = false;
    cfg.enable_poll_ring = false;
    cfg.shard_id = a.shard_id;
    cfg.num_shards = a.num_shards;

    assert(seagull::reactor_init(cfg));
    g_echo_group = 0;
    g_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(a.port), 4096, true, false);
    assert(g_listen_fd >= 0);
    assert(seagull_tcp::tcp_arm_accept(g_listen_fd, false, true) == 0);

    if a.shard_id == 0 {
        print("READY tcp_echo_mt ", a.port, " shards=", a.num_shards);
        flush_stdout();
    }

    while !seagull::reactor_should_stop() {
        let _ = seagull::reactor_poll_once(true, mt_on_accept, mt_on_step, mt_on_smp);
    }

    seagull::close_sync(g_listen_fd);
    seagull::reactor_shutdown();
}

fn parse_u32(s: const u8[:]) -> u32, bool {
    if s.len == 0 { return 0, false; }
    var v: u32 = 0;
    for ch in s {
        if ch < '0' || ch > '9' { return 0, false; }
        v = v * 10 + (ch - '0');
    }
    return v, true;
}

fn main() {
    var port: u16 = 19300;
    var num_shards: u32 = 4;

    let argc = arg_count();
    var i: i64 = 1;
    while i < argc {
        var a: u8[>..] = [];
        arg(i, a);
        if a[..] == "--port" && i + 1 < argc {
            var p: u8[>..] = [];
            arg(i + 1, p);
            let v, ok = parse_u32(p[..]);
            if ok && v > 0 && v <= 65535 { port = v as u16; }
            i += 1;
        } else if a[..] == "--shards" && i + 1 < argc {
            var p: u8[>..] = [];
            arg(i + 1, p);
            let v, ok = parse_u32(p[..]);
            if ok && v >= 1 && v <= 8 { num_shards = v; }
            i += 1;
        }
        i += 1;
    }

    var cpus: i32[64] = [-1; 64];
    let _ = seagull::resolve_placement(seagull::PLACE_MAX_SPREAD, num_shards, cpus[..num_shards]);

    if num_shards == 1 {
        let h0 = thread_spawn(shard_loop, ShardCfg { shard_id: 0, num_shards: 1, cpu_id: cpus[0], port: port });
        thread_wait(h0);
        return;
    }
    if num_shards == 2 {
        let h0 = thread_spawn(shard_loop, ShardCfg { shard_id: 0, num_shards: 2, cpu_id: cpus[0], port: port });
        let h1 = thread_spawn(shard_loop, ShardCfg { shard_id: 1, num_shards: 2, cpu_id: cpus[1], port: port });
        thread_wait(h0);
        thread_wait(h1);
        return;
    }
    // Default 4 shards (or up to 4 for 4-core demo)
    let h0 = thread_spawn(shard_loop, ShardCfg { shard_id: 0, num_shards: 4, cpu_id: cpus[0], port: port });
    let h1 = thread_spawn(shard_loop, ShardCfg { shard_id: 1, num_shards: 4, cpu_id: cpus[1], port: port });
    let h2 = thread_spawn(shard_loop, ShardCfg { shard_id: 2, num_shards: 4, cpu_id: cpus[2], port: port });
    let h3 = thread_spawn(shard_loop, ShardCfg { shard_id: 3, num_shards: 4, cpu_id: cpus[3], port: port });
    thread_wait(h0);
    thread_wait(h1);
    thread_wait(h2);
    thread_wait(h3);
}
