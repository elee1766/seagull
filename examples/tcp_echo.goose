// Shard-pinned SO_REUSEPORT TCP echo server built on seagull + seagull_tcp.
// Run multiple instances with `--listen 8080 --shard <i> --shards <N>` to scale
// locklessly across physical cores via kernel SO_REUSEPORT.
//
// Usage:
//   ./tcp_echo                                   (default: concurrent loopback self-test)
//   ./tcp_echo --self-test                       (explicit concurrent loopback self-test)
//   ./tcp_echo --listen [PORT] [--shard I] [--shards N]
import std;
import os;
import slot_pool;
import seagull from "..";
import seagull.tcp;

const IO_TIMEOUT_MS:     u32 = 30000;
const TEST_TIMEOUT_MS:   u32 = 5000;
const SELF_TEST_CLIENTS: i32 = 4;

// ---- Shard-local reactor state ----
var g_listen_fd:      i32  = -1;
var g_echo_group:     u8   = 0;
var g_clients_done:   i32  = 0;
var g_clients_ok:     i32  = 0;
var g_cli_bufs:       u8[1024] = [0; 1024];

// Non-yielding zero-copy RX->TX slice copy inside Goose arenas (zero C FFI bounce).
inline fn echo_copy_rx_to_tx(rx_id: u16, tx_id: u16, n: u32) -> bool {
    let src = seagull::rx_slice(rx_id, 0, n);
    let dst = seagull::tx_slice(tx_id);
    if src.len < n || dst.len < n {
        return false;
    }
    dst[..n].copy_from(src[..n]);
    return true;
}

// Echoes every received PBUF_RING chunk back using zero-copy rx_slice -> tx_slice
// + send_all with the TX slot parked on c.tx_held.
coro fn echo_server_conn(
    c: seagull::Conn&,
) -> bool resume seagull::Event {
    loop {
        var rf = seagull_tcp::recv_chunk { c, IO_TIMEOUT_MS };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, n, ok = result(rf);
        if !ok {
            return true;
        }

        let raw_tx = seagull_tcp::tx_alloc_best(c.ring, n > 4096);
        if raw_tx < 0 {
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            seagull::shard_metrics.tx_alloc_fails += 1;
            return false;
        }
        let tx_id = raw_tx as u16;
        let copied = echo_copy_rx_to_tx(rx_id, tx_id, n);
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        if !copied {
            seagull::tx_free(c.ring, tx_id);
            return false;
        }
        seagull::conn_park_tx(c, tx_id);

        let sok = seagull_tcp::send_all(c, tx_id, n, 0, IO_TIMEOUT_MS);
        seagull::conn_clear_tx(c);
        if !sok {
            return false;
        }
    }
}

// Concurrent loopback smoke client coroutine used in --self-test mode.
coro fn self_test_client(
    slot: u32,
    client_idx: i32,
    port: u16,
) -> bool resume seagull::Event {
    var cf = seagull_tcp::tcp_connect { seagull::addr_loopback_v4(port), TEST_TIMEOUT_MS };
    var cev = seagull::Event.Started;
    loop {
        let w, more = resume(cf, cev);
        if !more { break; }
        cev = yield w;
    }
    let fd, cok = result(cf);
    assert(cok && fd >= 0);

    let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(port));
    assert(cid != seagull::CONN_NONE);
    let c .= seagull::conns[cid];
    seagull::task_attach_conn(slot, cid);

    let base = (client_idx as i64) * 256;
    let msg = "seagull tcp_echo loopback round-trip!";
    for _ in 3 {
        let wok = seagull_tcp::send_bytes(c, msg, 0, TEST_TIMEOUT_MS);
        assert(wok);
        let rok = seagull_tcp::recv_exact(c, g_cli_bufs[base..base + msg.len], TEST_TIMEOUT_MS);
        assert(rok);
        assert(g_cli_bufs[base..base + msg.len] == msg);
    }

    g_clients_ok += 1;
    g_clients_done += 1;
    if g_clients_done >= SELF_TEST_CLIENTS {
        seagull::reactor_request_stop();
    }
    return true;
}

const KIND_NONE:   u8 = 0;
const KIND_SERVER: u8 = 1;
const KIND_CLIENT: u8 = 2;

var srv_frames: slot_pool<echo_server_conn> = slot_pool<echo_server_conn> { .. };
var cli_frames: slot_pool<self_test_client> = slot_pool<self_test_client> { .. };

struct SlotEntry {
    kind: u8,
    srv:  linear echo_server_conn&<u32 in srv_frames.items>?,
    cli:  linear self_test_client&<u32 in cli_frames.items>?,
}

var slot_table: SlotEntry[>..] = [];

fn ensure_slot_entry(slot: u32) {
    while slot_table.len <= slot {
        slot_table.push(SlotEntry { kind: KIND_NONE, srv: null, cli: null });
    }
}

fn release_slot_frame(slot: u32) {
    if slot >= slot_table.len { return; }
    let e .= slot_table[slot];
    let sf = take(e.srv);
    if sf { srv_frames.release(sf); }
    let cf = take(e.cli);
    if cf { cli_frames.release(cf); }
    e.kind = KIND_NONE;
}

fn on_accept(fd: i32, more: bool) {
    if fd >= 0 {
        let _ = seagull::tcp_configure_accepted(fd);
        let slot = seagull::task_alloc(g_echo_group);
        ensure_slot_entry(slot);
        let cid = seagull::conn_alloc(fd, false, seagull::addr_any_v4(0));
        assert(cid != seagull::CONN_NONE);
        let f = srv_frames.take(echo_server_conn { seagull::conns[cid] });
        seagull::task_attach_conn(slot, cid);
        let prev = replace(slot_table[slot].srv, f);
        if prev { srv_frames.release(prev); }
        slot_table[slot].kind = KIND_SERVER;
        seagull::task_wake(slot, seagull::Event.Started);
    }
    if !more && !seagull::reactor_should_stop() && g_listen_fd >= 0 {
        let _ = seagull_tcp::tcp_arm_accept(g_listen_fd, false, true);
    }
}

fn on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= slot_table.len {
        return seagull::Wait.Yield, false;
    }
    let kind = slot_table[slot].kind;
    if kind == KIND_SERVER {
        let f .= slot_table[slot].srv;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            release_slot_frame(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    if kind == KIND_CLIENT {
        let f .= slot_table[slot].cli;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            release_slot_frame(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    return seagull::Wait.Yield, false;
}

fn on_smp() {}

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
    var self_test = true;
    var listen_port: u16 = 8080;
    var shard_id: u32 = 0;
    var num_shards: u32 = 1;

    let argc = arg_count();
    var i: i64 = 1;
    while i < argc {
        var a: u8[>..] = [];
        arg(i, a);
        if a[..] == "--listen" {
            self_test = false;
            if i + 1 < argc {
                var p: u8[>..] = [];
                arg(i + 1, p);
                let parsed, ok = parse_u32(p[..]);
                if ok && parsed <= 65535 {
                    listen_port = parsed as u16;
                    i += 1;
                }
            }
        } else if a[..] == "--shard" && i + 1 < argc {
            var p: u8[>..] = [];
            arg(i + 1, p);
            let parsed, ok = parse_u32(p[..]);
            if ok {
                shard_id = parsed;
                i += 1;
            }
        } else if a[..] == "--shards" && i + 1 < argc {
            var p: u8[>..] = [];
            arg(i + 1, p);
            let parsed, ok = parse_u32(p[..]);
            if ok && parsed >= 1 && parsed <= 64 {
                num_shards = parsed;
                i += 1;
            }
        } else if a[..] == "--self-test" {
            self_test = true;
        }
        i += 1;
    }

    if shard_id >= num_shards {
        shard_id = 0;
    }

    // Resolve hardware-aware placement (distinct physical cores first) and pin shard thread.
    var cpus: i32[64] = [-1; 64];
    let _ = seagull::resolve_placement(seagull::PLACE_MAX_SPREAD, num_shards, cpus[..num_shards]);
    let _ = seagull::pin_thread(cpus[shard_id]);

    var sfd: i32 = -1;
    if !self_test {
        let _ = seagull::block_shutdown_signals();
        sfd = seagull::signalfd_create();
    }

    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 256;
    cfg.rx_count = 64;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 64;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 8;
    cfg.tx_large_size = 16384;
    cfg.dma_count = 4;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 256;
    cfg.enable_latency_ring = true;
    cfg.enable_poll_ring = false;
    cfg.shard_id = shard_id;
    cfg.num_shards = num_shards;
    cfg.signal_fd = sfd;

    assert(seagull::reactor_init(cfg));

    // Create a latency-sensitive CFS SchedGroup routed onto latency_ring.
    g_echo_group = seagull::sched_create_group(1000, seagull::Latency.Matters { budget_us: 250 });

    let bind_addr = if self_test {
        seagull::addr_loopback_v4(0)
    } else {
        seagull::addr_any_v4(listen_port)
    };
    g_listen_fd = seagull_tcp::tcp_listen(bind_addr, seagull_tcp::DEFAULT_BACKLOG, true, false);
    assert(g_listen_fd >= 0);
    let actual_port = seagull::sock_local_port(g_listen_fd);
    assert(actual_port > 0);
    assert(seagull_tcp::tcp_arm_accept(g_listen_fd, false, true) == 0);

    if self_test {
        for ci in SELF_TEST_CLIENTS {
            let cslot = seagull::task_alloc(0);
            ensure_slot_entry(cslot);
            let cf = cli_frames.take(self_test_client { cslot, ci, actual_port as u16 });
            let prev = replace(slot_table[cslot].cli, cf);
            if prev { cli_frames.release(prev); }
            slot_table[cslot].kind = KIND_CLIENT;
            seagull::task_wake(cslot, seagull::Event.Started);
        }
    } else {
        print("seagull tcp_echo shard ", shard_id, "/", num_shards, " (cpu ", cpus[shard_id],
              ") listening on 0.0.0.0:", actual_port, " (SO_REUSEPORT, Ctrl-C to stop)");
    }

    while !seagull::reactor_should_stop() {
        let _ = seagull::reactor_poll_once(true, on_accept, on_step, on_smp);
    }
    let _ = seagull::reactor_poll_once(false, on_accept, on_step, on_smp);

    for k in slot_table.len {
        release_slot_frame(k as u32);
        seagull::task_release(k as u32);
    }
    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    seagull::close_sync(g_listen_fd);
    if sfd >= 0 { seagull::close_sync(sfd); }
    seagull::reactor_shutdown();

    if self_test {
        assert(g_clients_done == SELF_TEST_CLIENTS && g_clients_ok == SELF_TEST_CLIENTS);
        print("tcp_echo self-test passed (", SELF_TEST_CLIENTS, " concurrent loopback connections, latency_ring enabled)");
    }
}
