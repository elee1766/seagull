// Live io_uring runtime torture & zero-leak audit test suite for seagull:
//   Scenario 1: TCP connection churn (64 sequential + overlapping, 1 B..12 KiB) + abrupt mid-stream closes
//   Scenario 2: Multishot UDP burst pressure (200 back-to-back 4-byte seq datagrams + replies every 10th)
//   Scenario 3: Timer cancel & timeout storm (32 concurrent recv_dgram/sleep_ms timeouts & cancellations)
//   Scenario 4: Mixed TCP + UDP + 4 KiB O_DIRECT Disk concurrent on one shard (enable_latency_ring + Latency.Matters)
import std;
import slot_pool;
import seagull from "..";
import seagull.tcp;
import seagull.udp;
import seagull.disk;

namespace d = seagull_disk;

const IO_TIMEOUT_MS: u32 = 5000;
const GUARD_NS:      u64 = 15_000_000_000;

fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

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

fn encode_u32_le(v: u32, dst: u8[:]) {
    dst[0] = (v & 0xFF) as u8;
    dst[1] = ((v >> 8) & 0xFF) as u8;
    dst[2] = ((v >> 16) & 0xFF) as u8;
    dst[3] = ((v >> 24) & 0xFF) as u8;
}

fn decode_u32_le(src: const u8[:]) -> u32 {
    let b0: u32 = src[0];
    let b1: u32 = src[1];
    let b2: u32 = src[2];
    let b3: u32 = src[3];
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

fn assert_zero_leaks(ring: u64) {
    assert(ring != 0);
    assert(seagull::tx_small_in_use(ring) == 0);
    assert(seagull::tx_large_in_use(ring) == 0);
    assert(seagull::dma_in_use(ring) == 0);
    assert(seagull::shard_metrics.conns_active == 0);
    assert(seagull::conns.items.len - seagull::conns.free_slots.len == 0);
    assert(seagull::rx_handles.items.len - seagull::rx_handles.free_slots.len == 0);
    assert(seagull::tx_handles.items.len - seagull::tx_handles.free_slots.len == 0);
    assert(seagull::dma_handles.items.len - seagull::dma_handles.free_slots.len == 0);
    assert(seagull::rx_queue.items.len - seagull::rx_queue.free_slots.len == 0);
    assert(seagull::timer_active_count() == 0);
    for &tm in seagull::task_meta {
        assert(!tm.live);
    }
}

fn pump_drain<OnAccept, OnStep>(turns: i32) {
    let ring = seagull::reactor.ring;
    if ring != 0 {
        if seagull::reactor.enable_latency_ring {
            let _ = seagull::ring_submit(ring, seagull::RING_LATENCY);
        }
        let _ = seagull::ring_submit(ring, seagull::RING_MAIN);
    }
    for _ in turns {
        let _ = seagull::reactor_poll_once(false, OnAccept, OnStep, noop_smp);
    }
}

// ============================================================================
// Scenario 1: TCP connection churn (64 sequential + overlapping) + abrupt close
// ============================================================================

const S1_TOTAL_CONNS: i32 = 64;
const S1_SEQ_CONNS:   i32 = 16;
const S1_WAVE_SIZE:   i32 = 8;
const S1_MAX_PAYLOAD: i64 = 12288; // 12 KiB
const S1_RX_CHUNK:    i64 = 4096;
const S1_SRV_LANES:   i32 = 16;

var g_s1_listen_fd:       i32 = -1;
var g_s1_port:            u16 = 0;
var g_s1_srv_accepted:    i32 = 0;
var g_s1_srv_done:        i32 = 0;
var g_s1_cli_done:        i32 = 0;
var g_s1_normal_verified: i32 = 0;
var g_s1_abrupt_done:     i32 = 0;

// Stable per-lane buffers (keeps coroutine frames tiny and alias-free across waves).
var g_s1_srv_buf: u8[65536] = [0; 65536]; // 16 lanes * 4096 B
var g_s1_cli_tx:  u8[98304] = [0; 98304]; // 8 lanes * 12288 B
var g_s1_cli_rx:  u8[98304] = [0; 98304]; // 8 lanes * 12288 B

fn s1_payload_len(idx: i32) -> i64 {
    if idx == 0  { return 1; }
    if idx == 1  { return 17; }
    if idx == 2  { return 512; }
    if idx == 3  { return 1; }      // abrupt connect+close (0-byte send)
    if idx == 4  { return 2047; }
    if idx == 5  { return 2048; }
    if idx == 6  { return 4095; }
    if idx == 7  { return 4096; }   // abrupt at 4 KiB boundary
    if idx == 8  { return 4097; }
    if idx == 9  { return 6000; }
    if idx == 10 { return 8192; }
    if idx == 11 { return 12288; }  // abrupt at 12 KiB boundary
    if idx == 12 { return 12288; }  // normal 12 KiB
    return 1 + (((idx as i64) * 1777 + 313) % S1_MAX_PAYLOAD);
}

inline fn s1_pattern_byte(idx: i32, pos: i64) -> u8 {
    return ((((idx as i64) * 131) + (pos * 37) + 17) & 0xFF) as u8;
}

coro fn s1_server(
    c: seagull::Conn&<u32 in seagull::conns.items>,
    srv_lane: i32,
) -> bool resume seagull::Event {
    let base: i64 = srv_lane * S1_RX_CHUNK;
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
            break;
        }
        let n64 = n as i64;
        assert(n64 <= S1_RX_CHUNK);
        let got = seagull::rx_read(c.ring, rx_id, 0, g_s1_srv_buf[base..base + n64]);
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        if got != n64 {
            break;
        }
        let wok = seagull_tcp::send_bytes(c, g_s1_srv_buf[base..base + n64], 0, IO_TIMEOUT_MS);
        if !wok {
            // Expected on abrupt client close mid-stream (EPIPE / ECONNRESET).
            break;
        }
    }
    g_s1_srv_done += 1;
    return true;
}

coro fn s1_client(
    slot: u32,
    port: u16,
    conn_idx: i32,
    cli_lane: i32,
) -> bool resume seagull::Event {
    var cf = seagull_tcp::tcp_connect { seagull::addr_loopback_v4(port), IO_TIMEOUT_MS };
    var cev = seagull::Event.Started;
    loop {
        let w, more = resume(cf, cev);
        if !more { break; }
        cev = yield w;
    }
    let fd, cok = result(cf);
    assert(cok && fd >= 0);

    let c_lin = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(port));
    let c .= c_lin;
    seagull::task_attach_conn(slot, c_lin);

    let plen = s1_payload_len(conn_idx);
    let base: i64 = cli_lane * S1_MAX_PAYLOAD;
    for i in plen {
        g_s1_cli_tx[base + i] = s1_pattern_byte(conn_idx, i);
    }

    let is_abrupt = (conn_idx % 4) == 3;
    if is_abrupt {
        if conn_idx == 3 {
            // Connect and abruptly close without sending data.
            let _ = seagull::yield_now();
        } else {
            // Send partial or full stream and abruptly close without reading echo.
            let send_len = if ((conn_idx / 4) % 2) == 0 && plen > 2 { plen / 2 } else { plen };
            let _ = seagull_tcp::send_bytes(c, g_s1_cli_tx[base..base + send_len], 0, IO_TIMEOUT_MS);
            if ((conn_idx / 4) % 2) == 0 {
                let _ = seagull::yield_now();
            }
        }
        g_s1_abrupt_done += 1;
        g_s1_cli_done += 1;
        return true;
    }

    let sok = seagull_tcp::send_bytes(c, g_s1_cli_tx[base..base + plen], 0, IO_TIMEOUT_MS);
    assert(sok);
    let rok = seagull_tcp::recv_exact(c, g_s1_cli_rx[base..base + plen], IO_TIMEOUT_MS);
    assert(rok);
    for i in plen {
        assert(g_s1_cli_rx[base + i] == g_s1_cli_tx[base + i]);
    }

    g_s1_normal_verified += 1;
    g_s1_cli_done += 1;
    return true;
}

const S1_KIND_NONE: u8 = 0;
const S1_KIND_SRV:  u8 = 1;
const S1_KIND_CLI:  u8 = 2;

var s1_srv_frames: slot_pool<s1_server> = slot_pool<s1_server> { .. };
var s1_cli_frames: slot_pool<s1_client> = slot_pool<s1_client> { .. };

struct S1Slot {
    kind: u8,
    srv:  linear s1_server&<u32 in s1_srv_frames.items>?,
    cli:  linear s1_client&<u32 in s1_cli_frames.items>?,
}

var s1_slots: S1Slot[>..] = [];

fn s1_ensure_slot(slot: u32) {
    while s1_slots.len <= slot {
        s1_slots.push(S1Slot { kind: S1_KIND_NONE, srv: null, cli: null });
    }
}

fn s1_release_slot(slot: u32) {
    if slot >= s1_slots.len { return; }
    let e .= s1_slots[slot];
    let sf = take(e.srv);
    if sf { s1_srv_frames.release(sf); }
    let cf = take(e.cli);
    if cf { s1_cli_frames.release(cf); }
    e.kind = S1_KIND_NONE;
}

fn s1_on_accept(fd: i32, more: bool) {
    if fd >= 0 {
        let _ = seagull::tcp_configure_accepted(fd);
        let lane = g_s1_srv_accepted % S1_SRV_LANES;
        g_s1_srv_accepted += 1;
        let slot = seagull::task_alloc(0);
        s1_ensure_slot(slot);
        let c_lin = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(0));
        let f = s1_srv_frames.take(s1_server { c_lin, lane });
        seagull::task_attach_conn(slot, c_lin);
        let prev = replace(s1_slots[slot].srv, f);
        if prev { s1_srv_frames.release(prev); }
        s1_slots[slot].kind = S1_KIND_SRV;
        seagull::task_wake(slot, seagull::Event.Started);
    }
    if !more && g_s1_srv_accepted < S1_TOTAL_CONNS && g_s1_listen_fd >= 0 {
        assert(seagull_tcp::tcp_arm_accept(g_s1_listen_fd, false, true) == 0);
    }
}

fn s1_on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= s1_slots.len {
        return seagull::Wait.Yield, false;
    }
    let kind = s1_slots[slot].kind;
    if kind == S1_KIND_SRV {
        let f .= s1_slots[slot].srv;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            s1_release_slot(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    if kind == S1_KIND_CLI {
        let f .= s1_slots[slot].cli;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            s1_release_slot(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    return seagull::Wait.Yield, false;
}

fn s1_spawn_client(conn_idx: i32, cli_lane: i32) {
    let slot = seagull::task_alloc(0);
    s1_ensure_slot(slot);
    let cf = s1_cli_frames.take(s1_client { slot, g_s1_port, conn_idx, cli_lane });
    let prev = replace(s1_slots[slot].cli, cf);
    if prev { s1_cli_frames.release(prev); }
    s1_slots[slot].kind = S1_KIND_CLI;
    seagull::task_wake(slot, seagull::Event.Started);
}

fn run_scenario_1() {
    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 512;
    cfg.rx_count = 128;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 128;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 32;
    cfg.tx_large_size = 16384;
    cfg.dma_count = 4;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 128;
    cfg.enable_latency_ring = false;
    cfg.enable_poll_ring = false;
    assert(seagull::reactor_init(cfg));

    g_s1_srv_accepted = 0;
    g_s1_srv_done = 0;
    g_s1_cli_done = 0;
    g_s1_normal_verified = 0;
    g_s1_abrupt_done = 0;

    g_s1_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(0), 256, false, false);
    assert(g_s1_listen_fd >= 0);
    let lp = seagull::sock_local_port(g_s1_listen_fd);
    assert(lp > 0);
    g_s1_port = lp as u16;

    assert(seagull_tcp::tcp_arm_accept(g_s1_listen_fd, false, true) == 0);

    let deadline = seagull::now_ns() + GUARD_NS;

    // 1a. 16 sequential connections (1 B..12 KiB, including 4 abrupt closes).
    for idx in S1_SEQ_CONNS {
        s1_spawn_client(idx, 0);
        let target = idx + 1;
        while g_s1_cli_done < target || g_s1_srv_done < target {
            let _ = seagull::reactor_poll_once(true, s1_on_accept, s1_on_step, noop_smp);
            assert(seagull::now_ns() < deadline);
        }
    }

    // 1b. 48 overlapping connections in 6 waves of 8 concurrent connections.
    var next_idx: i32 = S1_SEQ_CONNS;
    while next_idx < S1_TOTAL_CONNS {
        let wave_end = if next_idx + S1_WAVE_SIZE <= S1_TOTAL_CONNS {
            next_idx + S1_WAVE_SIZE
        } else {
            S1_TOTAL_CONNS
        };
        var lane: i32 = 0;
        var idx = next_idx;
        while idx < wave_end {
            s1_spawn_client(idx, lane);
            lane += 1;
            idx += 1;
        }
        while g_s1_cli_done < wave_end || g_s1_srv_done < wave_end {
            let _ = seagull::reactor_poll_once(true, s1_on_accept, s1_on_step, noop_smp);
            assert(seagull::now_ns() < deadline);
        }
        next_idx = wave_end;
    }

    // Cancel multishot accept and drain OP_CLOSE / OP_CANCEL CQEs.
    let _ = seagull::submit_cancel(
        seagull::reactor.ring,
        seagull::RING_MAIN,
        seagull::pack_ud(0, seagull::OP_ACCEPT, 0),
        seagull::pack_ud(0, seagull::OP_CANCEL, 0),
    );
    pump_drain(6, s1_on_accept, s1_on_step);

    for i in s1_slots.len {
        s1_release_slot(i as u32);
    }
    seagull::close_sync(g_s1_listen_fd);
    g_s1_listen_fd = -1;

    assert(g_s1_srv_accepted == S1_TOTAL_CONNS);
    assert(g_s1_srv_done == S1_TOTAL_CONNS);
    assert(g_s1_cli_done == S1_TOTAL_CONNS);
    assert(g_s1_normal_verified == 48);
    assert(g_s1_abrupt_done == 16);
    assert(s1_srv_frames.items.len - s1_srv_frames.free_slots.len == 0);
    assert(s1_cli_frames.items.len - s1_cli_frames.free_slots.len == 0);

    let ring = seagull::reactor.ring;
    assert_zero_leaks(ring);
    seagull::reactor_shutdown();

    print("  [ok] Scenario 1: 64 TCP connections (48 echo 1B..12KiB + 16 abrupt closes), zero leaks");
}

// ============================================================================
// Scenario 2: Multishot UDP burst pressure (200 packets + replies every 10th)
// ============================================================================

const S2_TOTAL_PKTS:  u32 = 200;
const S2_BURST_SIZE:  u32 = 20;
const S2_REPLY_EVERY: u32 = 10;

var g_s2_srv_meta:    seagull::DgramMeta = zero_meta();
var g_s2_cli_meta:    seagull::DgramMeta = zero_meta();
var g_s2_srv_tx:      u8[4] = [0; 4];
var g_s2_cli_tx:      u8[4] = [0; 4];
var g_s2_srv_got:     u32  = 0;
var g_s2_cli_replies: u32  = 0;
var g_s2_srv_done:    bool = false;
var g_s2_cli_done:    bool = false;

coro fn s2_udp_server(srv_fd: i32, expect_cli_port: u16) -> bool resume seagull::Event {
    var expected: u32 = 0;
    var pbuf: u8[8] = [0; 8];

    while expected < S2_TOTAL_PKTS {
        g_s2_srv_meta = zero_meta();
        var rf = seagull_udp::recv_dgram { srv_fd, false, IO_TIMEOUT_MS, g_s2_srv_meta };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, ok = result(rf);
        assert(ok);
        assert(seagull::addr_port(g_s2_srv_meta.peer) == expect_cli_port);

        let nseg = seagull_udp::dgram_gro_count(g_s2_srv_meta);
        assert(nseg >= 1);

        var reply_pending = false;
        var reply_seq: u32 = 0;
        let peer = g_s2_srv_meta.peer;

        for s in nseg {
            let off, slen = seagull_udp::dgram_gro_segment(g_s2_srv_meta, s);
            assert(slen == 4);
            let n = seagull::rx_read(seagull::reactor.ring, rx_id, off, pbuf[..4]);
            assert(n == 4);
            let seq = decode_u32_le(pbuf[..4]);
            assert(seq == expected);
            if (seq % S2_REPLY_EVERY) == (S2_REPLY_EVERY - 1) {
                reply_pending = true;
                reply_seq = seq;
            }
            expected += 1;
            g_s2_srv_got += 1;
        }
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;

        if reply_pending {
            // While suspended in send_dgram_bytes, the client's remaining burst packets
            // land in this task's per-task multishot OP_RECVMSG FIFO queue.
            encode_u32_le(reply_seq, g_s2_srv_tx[..]);
            let sent = seagull_udp::send_dgram_bytes(
                srv_fd, false, g_s2_srv_tx[..], peer, seagull::OptIp.None, 0, 0, 0, IO_TIMEOUT_MS,
            );
            assert(sent);
        }
    }
    return true;
}

coro fn s2_udp_client(cli_fd: i32, srv_port: u16) -> bool resume seagull::Event {
    // Let server arm its multishot OP_RECVMSG first so packet 0 never races setup.
    let yok = seagull::yield_now();
    assert(yok);

    let dst = seagull::addr_loopback_v4(srv_port);
    var rbuf: u8[8] = [0; 8];
    var seq: u32 = 0;

    while seq < S2_TOTAL_PKTS {
        let burst_start = seq;
        var sent_in_burst: u32 = 0;
        while sent_in_burst < S2_BURST_SIZE && seq < S2_TOTAL_PKTS {
            encode_u32_le(seq, g_s2_cli_tx[..]);
            let ok = seagull_udp::send_dgram_bytes(
                cli_fd, false, g_s2_cli_tx[..], dst, seagull::OptIp.None, 0, 0, 0, IO_TIMEOUT_MS,
            );
            assert(ok);
            seq += 1;
            sent_in_burst += 1;
        }

        // Expect 2 interleaved server replies per 20-packet burst (at +9 and +19).
        let expect_r0 = burst_start + 9;
        let expect_r1 = burst_start + 19;
        var r_idx: u32 = 0;
        while r_idx < 2 {
            g_s2_cli_meta = zero_meta();
            var rf = seagull_udp::recv_dgram { cli_fd, false, IO_TIMEOUT_MS, g_s2_cli_meta };
            var rev = seagull::Event.Started;
            loop {
                let w, more = resume(rf, rev);
                if !more { break; }
                rev = yield w;
            }
            let rx_id, rok = result(rf);
            assert(rok);
            assert(seagull::addr_port(g_s2_cli_meta.peer) == srv_port);
            assert(g_s2_cli_meta.payload_len == 4);
            let n = seagull::rx_read(
                seagull::reactor.ring, rx_id, g_s2_cli_meta.payload_offset, rbuf[..4],
            );
            seagull::rx_recycle(seagull::reactor.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            assert(n == 4);
            let got_seq = decode_u32_le(rbuf[..4]);
            let want_seq = if r_idx == 0 { expect_r0 } else { expect_r1 };
            assert(got_seq == want_seq);
            g_s2_cli_replies += 1;
            r_idx += 1;
        }
    }
    return true;
}

var s2_srv_slot:  u32 = 0;
var s2_cli_slot:  u32 = 0;
var s2_srv_frame: s2_udp_server = s2_udp_server { 0, 0 };
var s2_cli_frame: s2_udp_client = s2_udp_client { 0, 0 };

fn s2_on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot == s2_srv_slot {
        let w, more = resume(s2_srv_frame, ev);
        if !more {
            assert(result(s2_srv_frame));
            g_s2_srv_done = true;
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    assert(slot == s2_cli_slot);
    let w, more = resume(s2_cli_frame, ev);
    if !more {
        assert(result(s2_cli_frame));
        g_s2_cli_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn run_scenario_2() {
    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 512;
    cfg.rx_count = 512;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 128;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 16;
    cfg.tx_large_size = 16384;
    cfg.dma_count = 4;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 64;
    cfg.enable_latency_ring = false;
    cfg.enable_poll_ring = false;
    assert(seagull::reactor_init(cfg));

    let srv_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, false);
    let cli_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, false);
    assert(srv_fd >= 0 && cli_fd >= 0);

    let srv_port_i = seagull::sock_local_port(srv_fd);
    let cli_port_i = seagull::sock_local_port(cli_fd);
    assert(srv_port_i > 0 && cli_port_i > 0);
    let srv_port = srv_port_i as u16;
    let cli_port = cli_port_i as u16;

    g_s2_srv_got = 0;
    g_s2_cli_replies = 0;
    g_s2_srv_done = false;
    g_s2_cli_done = false;

    s2_srv_slot = seagull::task_alloc(0);
    s2_cli_slot = seagull::task_alloc(0);
    s2_srv_frame = s2_udp_server { srv_fd, cli_port };
    s2_cli_frame = s2_udp_client { cli_fd, srv_port };

    seagull::task_wake(s2_srv_slot, seagull::Event.Started);
    seagull::task_wake(s2_cli_slot, seagull::Event.Started);

    let deadline = seagull::now_ns() + GUARD_NS;
    while !g_s2_srv_done || !g_s2_cli_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, s2_on_step, noop_smp);
        assert(seagull::now_ns() < deadline);
    }

    // Drain OP_CANCEL CQEs emitted by task_release -> task_cancel_recvmsg.
    pump_drain(6, noop_accept, s2_on_step);

    seagull::close_sync(srv_fd);
    seagull::close_sync(cli_fd);

    let rx_q_peak = seagull::rx_queue.items.len;
    assert(g_s2_srv_got == S2_TOTAL_PKTS);
    assert(g_s2_cli_replies == S2_TOTAL_PKTS / S2_REPLY_EVERY);
    assert(rx_q_peak > 0);

    let ring = seagull::reactor.ring;
    assert_zero_leaks(ring);
    seagull::reactor_shutdown();

    print("  [ok] Scenario 2: 200 UDP datagrams in order + 20 interleaved replies (rx_queue peak=", rx_q_peak, "), zero leaks");
}

// ============================================================================
// Scenario 3: Timer cancel & timeout storm (32 concurrent tasks + stale check)
// ============================================================================

const S3_WORKERS:    i32 = 32;
const S3_IDLE_FDS:   i32 = 16;

const S3_MODE_SLEEP_TO:   u8 = 0; // idx 0..7:   sleep_ms timeout -> Event.TimedOut
const S3_MODE_RECV_RAW:   u8 = 1; // idx 8..11:  Wait.RecvMsg timeout -> Event.TimedOut
const S3_MODE_RECV_API:   u8 = 2; // idx 12..15: seagull_udp::recv_dgram timeout -> ok == false
const S3_MODE_SLEEP_CANC: u8 = 3; // idx 16..23: long sleep cancelled -> Event.Cancel
const S3_MODE_RECV_CANC:  u8 = 4; // idx 24..31: long recv_dgram cancelled -> Event.Cancel

var g_s3_fds:            i32[16] = [-1; 16];
var g_s3_ports:          u16[16] = [0; 16];
var g_s3_cancel_slots:   u32[16] = [0; 16];
var g_s3_cancel_gens:    u32[16] = [0; 16];
var g_s3_metas:          seagull::DgramMeta[16] = [zero_meta(); 16];

var g_s3_sleep_timeouts: i32  = 0;
var g_s3_recv_timeouts:  i32  = 0;
var g_s3_sleep_cancels:  i32  = 0;
var g_s3_recv_cancels:   i32  = 0;
var g_s3_workers_done:   i32  = 0;
var g_s3_canceller_done: bool = false;
var g_s3_sentinel_ok:    bool = false;
var g_s3_sentinel_done:  bool = false;
var g_s3_probe_done:     bool = false;
var g_s3_stale_wakes:    i32  = 0;

coro fn s3_worker(mode: u8, fd: i32, meta_idx: i32, timeout_ms: u32) -> bool resume seagull::Event {
    if mode == S3_MODE_SLEEP_TO {
        let ev = yield (seagull::Wait.Sleep { ms: timeout_ms }) as (TimedOut, Cancel);
        match ev {
            TimedOut => { g_s3_sleep_timeouts += 1; },
            Cancel   => { assert(false); },
        }
        g_s3_workers_done += 1;
        return true;
    }
    if mode == S3_MODE_RECV_RAW {
        let ev = yield (seagull::Wait.RecvMsg {
            fd: fd,
            fixed: false,
            timeout_ms: timeout_ms,
        }) as (Received, TimedOut, Closed, Err, Cancel);
        match ev {
            TimedOut => { g_s3_recv_timeouts += 1; },
            Received r => {
                seagull::rx_recycle(seagull::reactor.ring, r.rx_id);
                assert(false);
            },
            _ => { assert(false); },
        }
        g_s3_workers_done += 1;
        return true;
    }
    if mode == S3_MODE_RECV_API {
        g_s3_metas[meta_idx] = zero_meta();
        var rf = seagull_udp::recv_dgram { fd, false, timeout_ms, g_s3_metas[meta_idx] };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let _, ok = result(rf);
        assert(!ok);
        g_s3_recv_timeouts += 1;
        g_s3_workers_done += 1;
        return true;
    }
    if mode == S3_MODE_SLEEP_CANC {
        let ev = yield (seagull::Wait.Sleep { ms: timeout_ms }) as (TimedOut, Cancel);
        match ev {
            Cancel   => { g_s3_sleep_cancels += 1; },
            TimedOut => { assert(false); },
        }
        g_s3_workers_done += 1;
        return true;
    }
    // S3_MODE_RECV_CANC
    let ev = yield (seagull::Wait.RecvMsg {
        fd: fd,
        fixed: false,
        timeout_ms: timeout_ms,
    }) as (Received, TimedOut, Closed, Err, Cancel);
    match ev {
        Cancel => { g_s3_recv_cancels += 1; },
        Received r => {
            seagull::rx_recycle(seagull::reactor.ring, r.rx_id);
            assert(false);
        },
        _ => { assert(false); },
    }
    g_s3_workers_done += 1;
    return true;
}

coro fn s3_canceller() -> bool resume seagull::Event {
    let s1 = seagull::sleep_ms(8);
    assert(s1);
    // Cancel all 8 sleeping tasks while short timeouts are actively firing.
    for i in 8 {
        seagull::task_cancel(g_s3_cancel_slots[i], g_s3_cancel_gens[i]);
    }
    let s2 = seagull::sleep_ms(4);
    assert(s2);
    // Cancel all 8 recv_dgram tasks mid-flight.
    for i in 8..16 {
        seagull::task_cancel(g_s3_cancel_slots[i], g_s3_cancel_gens[i]);
    }
    g_s3_canceller_done = true;
    return true;
}

// Reuses a freed slot from the storm to confirm zero stale CQE wakes arrive.
coro fn s3_sentinel() -> bool resume seagull::Event {
    let ev = yield (seagull::Wait.Sleep { ms: 20 }) as (TimedOut, Cancel);
    match ev {
        TimedOut => { g_s3_sentinel_ok = true; },
        Cancel   => { g_s3_stale_wakes += 1; },
    }
    g_s3_sentinel_done = true;
    return true;
}

// Sends late UDP packets to sockets whose tasks already timed out or were cancelled.
coro fn s3_late_probe(probe_fd: i32, port_timed_out: u16, port_cancelled: u16) -> bool resume seagull::Event {
    let msg = "late";
    let ok1 = seagull_udp::send_dgram_bytes(
        probe_fd, false, msg[..], seagull::addr_loopback_v4(port_timed_out),
        seagull::OptIp.None, 0, 0, 0, IO_TIMEOUT_MS,
    );
    let ok2 = seagull_udp::send_dgram_bytes(
        probe_fd, false, msg[..], seagull::addr_loopback_v4(port_cancelled),
        seagull::OptIp.None, 0, 0, 0, IO_TIMEOUT_MS,
    );
    assert(ok1 && ok2);
    g_s3_probe_done = true;
    return true;
}

const S3_KIND_NONE:      u8 = 0;
const S3_KIND_WORKER:    u8 = 1;
const S3_KIND_CANCELLER: u8 = 2;
const S3_KIND_SENTINEL:  u8 = 3;
const S3_KIND_PROBE:     u8 = 4;

var s3_worker_frames:    slot_pool<s3_worker>     = slot_pool<s3_worker>     { .. };
var s3_canceller_frames: slot_pool<s3_canceller>  = slot_pool<s3_canceller>  { .. };
var s3_sentinel_frames:  slot_pool<s3_sentinel>   = slot_pool<s3_sentinel>   { .. };
var s3_probe_frames:     slot_pool<s3_late_probe> = slot_pool<s3_late_probe> { .. };

struct S3Slot {
    kind:      u8,
    worker:    linear s3_worker&<u32 in s3_worker_frames.items>?,
    canceller: linear s3_canceller&<u32 in s3_canceller_frames.items>?,
    sentinel:  linear s3_sentinel&<u32 in s3_sentinel_frames.items>?,
    probe:     linear s3_late_probe&<u32 in s3_probe_frames.items>?,
}

var s3_slots: S3Slot[>..] = [];

fn s3_ensure_slot(slot: u32) {
    while s3_slots.len <= slot {
        s3_slots.push(S3Slot {
            kind: S3_KIND_NONE,
            worker: null,
            canceller: null,
            sentinel: null,
            probe: null,
        });
    }
}

fn s3_release_slot(slot: u32) {
    if slot >= s3_slots.len { return; }
    let e .= s3_slots[slot];
    let wf = take(e.worker);
    if wf { s3_worker_frames.release(wf); }
    let cf = take(e.canceller);
    if cf { s3_canceller_frames.release(cf); }
    let sf = take(e.sentinel);
    if sf { s3_sentinel_frames.release(sf); }
    let pf = take(e.probe);
    if pf { s3_probe_frames.release(pf); }
    e.kind = S3_KIND_NONE;
}

fn s3_on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= s3_slots.len || s3_slots[slot].kind == S3_KIND_NONE {
        g_s3_stale_wakes += 1;
        return seagull::Wait.Yield, false;
    }
    let kind = s3_slots[slot].kind;
    if kind == S3_KIND_WORKER {
        let f .= s3_slots[slot].worker;
        guard f else { g_s3_stale_wakes += 1; return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            s3_release_slot(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    if kind == S3_KIND_CANCELLER {
        let f .= s3_slots[slot].canceller;
        guard f else { g_s3_stale_wakes += 1; return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            s3_release_slot(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    if kind == S3_KIND_SENTINEL {
        let f .= s3_slots[slot].sentinel;
        guard f else { g_s3_stale_wakes += 1; return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            s3_release_slot(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    if kind == S3_KIND_PROBE {
        let f .= s3_slots[slot].probe;
        guard f else { g_s3_stale_wakes += 1; return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more {
            s3_release_slot(slot);
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    g_s3_stale_wakes += 1;
    return seagull::Wait.Yield, false;
}

fn run_scenario_3() {
    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 256;
    cfg.rx_count = 128;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 64;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 8;
    cfg.tx_large_size = 4096;
    cfg.dma_count = 4;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 64;
    cfg.enable_latency_ring = false;
    cfg.enable_poll_ring = false;
    assert(seagull::reactor_init(cfg));

    for i in S3_IDLE_FDS {
        let fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, false);
        assert(fd >= 0);
        let p = seagull::sock_local_port(fd);
        assert(p > 0);
        g_s3_fds[i] = fd;
        g_s3_ports[i] = p as u16;
    }
    let probe_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, false);
    assert(probe_fd >= 0);

    g_s3_sleep_timeouts = 0;
    g_s3_recv_timeouts = 0;
    g_s3_sleep_cancels = 0;
    g_s3_recv_cancels = 0;
    g_s3_workers_done = 0;
    g_s3_canceller_done = false;
    g_s3_sentinel_ok = false;
    g_s3_sentinel_done = false;
    g_s3_probe_done = false;
    g_s3_stale_wakes = 0;

    // Launch 32 concurrent workers: 8 sleep_to + 8 recv_to + 8 sleep_cancel + 8 recv_cancel.
    for idx in S3_WORKERS {
        let slot = seagull::task_alloc(0);
        let gen = seagull::task_meta[slot].gen;
        s3_ensure_slot(slot);

        var mode: u8 = S3_MODE_SLEEP_TO;
        var fd: i32 = -1;
        var midx: i32 = 0;
        var tmo: u32 = 0;

        if idx < 8 {
            mode = S3_MODE_SLEEP_TO;
            tmo = (5 + idx * 4) as u32;
        } else if idx < 12 {
            mode = S3_MODE_RECV_RAW;
            fd = g_s3_fds[idx - 8];
            midx = idx - 8;
            tmo = (6 + (idx - 8) * 4) as u32;
        } else if idx < 16 {
            mode = S3_MODE_RECV_API;
            fd = g_s3_fds[idx - 8];
            midx = idx - 8;
            tmo = (6 + (idx - 8) * 4) as u32;
        } else if idx < 24 {
            mode = S3_MODE_SLEEP_CANC;
            tmo = 2000;
            g_s3_cancel_slots[idx - 16] = slot;
            g_s3_cancel_gens[idx - 16] = gen;
        } else {
            mode = S3_MODE_RECV_CANC;
            fd = g_s3_fds[8 + (idx - 24)];
            midx = 8 + (idx - 24);
            tmo = 2000;
            g_s3_cancel_slots[idx - 16] = slot;
            g_s3_cancel_gens[idx - 16] = gen;
        }

        let wf = s3_worker_frames.take(s3_worker { mode, fd, midx, tmo });
        let prev = replace(s3_slots[slot].worker, wf);
        if prev { s3_worker_frames.release(prev); }
        s3_slots[slot].kind = S3_KIND_WORKER;
        seagull::task_wake(slot, seagull::Event.Started);
    }

    // Launch canceller coroutine.
    {
        let cslot = seagull::task_alloc(0);
        s3_ensure_slot(cslot);
        let cf = s3_canceller_frames.take(s3_canceller {});
        let prev = replace(s3_slots[cslot].canceller, cf);
        if prev { s3_canceller_frames.release(prev); }
        s3_slots[cslot].kind = S3_KIND_CANCELLER;
        seagull::task_wake(cslot, seagull::Event.Started);
    }

    let deadline = seagull::now_ns() + GUARD_NS;
    while g_s3_workers_done < S3_WORKERS || !g_s3_canceller_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, s3_on_step, noop_smp);
        assert(seagull::now_ns() < deadline);
    }

    // Launch sentinel (reusing freed slot) + late UDP probe to timed-out & cancelled fds.
    {
        let sslot = seagull::task_alloc(0);
        s3_ensure_slot(sslot);
        let sf = s3_sentinel_frames.take(s3_sentinel {});
        let prev = replace(s3_slots[sslot].sentinel, sf);
        if prev { s3_sentinel_frames.release(prev); }
        s3_slots[sslot].kind = S3_KIND_SENTINEL;
        seagull::task_wake(sslot, seagull::Event.Started);

        let pslot = seagull::task_alloc(0);
        s3_ensure_slot(pslot);
        let pf = s3_probe_frames.take(s3_late_probe { probe_fd, g_s3_ports[0], g_s3_ports[8] });
        let prev2 = replace(s3_slots[pslot].probe, pf);
        if prev2 { s3_probe_frames.release(prev2); }
        s3_slots[pslot].kind = S3_KIND_PROBE;
        seagull::task_wake(pslot, seagull::Event.Started);
    }

    while !g_s3_sentinel_done || !g_s3_probe_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, s3_on_step, noop_smp);
        assert(seagull::now_ns() < deadline);
    }

    pump_drain(6, noop_accept, s3_on_step);

    for i in s3_slots.len {
        s3_release_slot(i as u32);
    }
    for i in S3_IDLE_FDS {
        seagull::close_sync(g_s3_fds[i]);
        g_s3_fds[i] = -1;
    }
    seagull::close_sync(probe_fd);

    assert(g_s3_sleep_timeouts == 8);
    assert(g_s3_recv_timeouts == 8);
    assert(g_s3_sleep_cancels == 8);
    assert(g_s3_recv_cancels == 8);
    assert(g_s3_sentinel_ok);
    assert(g_s3_stale_wakes == 0);
    assert(seagull::shard_metrics.timeouts >= 16);
    assert(s3_worker_frames.items.len - s3_worker_frames.free_slots.len == 0);
    assert(s3_canceller_frames.items.len - s3_canceller_frames.free_slots.len == 0);
    assert(s3_sentinel_frames.items.len - s3_sentinel_frames.free_slots.len == 0);
    assert(s3_probe_frames.items.len - s3_probe_frames.free_slots.len == 0);

    let ring = seagull::reactor.ring;
    assert_zero_leaks(ring);
    seagull::reactor_shutdown();

    print("  [ok] Scenario 3: 32 concurrent timers/cancels (16 TimedOut + 16 Cancel), zero stale wakes, zero leaks");
}

// ============================================================================
// Scenario 4: Mixed TCP + UDP + 4 KiB O_DIRECT Disk concurrent on one shard
//             (enable_latency_ring: true + Latency.Matters scheduling group)
// ============================================================================

const S4_TCP_CONNS:    i32 = 4;
const S4_TCP_PAYLOAD:  i64 = 5120; // 5 KiB -> exercises large TX + multi-chunk RX
const S4_UDP_PKTS:     u32 = 40;
const S4_UDP_BURST:    u32 = 10;
const S4_DISK_ITERS:   i32 = 8;
const S4_DISK_BLOCK:   i64 = 4096;

var g_s4_lat_gid:      u8   = 0;
var g_s4_listen_fd:    i32  = -1;
var g_s4_tcp_port:     u16  = 0;
var g_s4_tcp_accepted: i32  = 0;
var g_s4_tcp_srv_done: i32  = 0;
var g_s4_tcp_cli_done: i32  = 0;
var g_s4_udp_srv_got:  u32  = 0;
var g_s4_udp_replies:  u32  = 0;
var g_s4_udp_srv_done: bool = false;
var g_s4_udp_cli_done: bool = false;
var g_s4_disk_done:    bool = false;
var g_s4_disk_ok:      bool = false;

var g_s4_tcp_srv_buf:  u8[16384] = [0; 16384]; // 4 lanes * 4096 B
var g_s4_tcp_cli_tx:   u8[20480] = [0; 20480]; // 4 lanes * 5120 B
var g_s4_tcp_cli_rx:   u8[20480] = [0; 20480]; // 4 lanes * 5120 B
var g_s4_udp_srv_meta: seagull::DgramMeta = zero_meta();
var g_s4_udp_cli_meta: seagull::DgramMeta = zero_meta();
var g_s4_udp_srv_tx:   u8[4]   = [0; 4];
var g_s4_udp_cli_tx:   u8[4]   = [0; 4];
var g_s4_disk_tx:      u8[4096]  = [0; 4096];
var g_s4_disk_rx:      u8[4096]  = [0; 4096];

coro fn s4_tcp_server(
    c: seagull::Conn&<u32 in seagull::conns.items>,
    lane: i32,
) -> bool resume seagull::Event {
    let base: i64 = lane * 4096;
    loop {
        var rf = seagull_tcp::recv_chunk { c, IO_TIMEOUT_MS };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, n, ok = result(rf);
        if !ok { break; }
        let n64: i64 = n;
        let got = seagull::rx_read(c.ring, rx_id, 0, g_s4_tcp_srv_buf[base..base + n64]);
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        assert(got == n64);
        let wok = seagull_tcp::send_bytes(c, g_s4_tcp_srv_buf[base..base + n64], 0, IO_TIMEOUT_MS);
        assert(wok);
    }
    g_s4_tcp_srv_done += 1;
    return true;
}

coro fn s4_tcp_client(slot: u32, port: u16, lane: i32) -> bool resume seagull::Event {
    var cf = seagull_tcp::tcp_connect { seagull::addr_loopback_v4(port), IO_TIMEOUT_MS };
    var cev = seagull::Event.Started;
    loop {
        let w, more = resume(cf, cev);
        if !more { break; }
        cev = yield w;
    }
    let fd, cok = result(cf);
    assert(cok && fd >= 0);

    let c_lin = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(port));
    let c .= c_lin;
    seagull::task_attach_conn(slot, c_lin);

    let base: i64 = lane * S4_TCP_PAYLOAD;
    for round in 2 {
        for i in S4_TCP_PAYLOAD {
            g_s4_tcp_cli_tx[base + i] = ((lane * 53 + round * 97 + i * 19) & 0xFF) as u8;
        }
        let sok = seagull_tcp::send_bytes(c, g_s4_tcp_cli_tx[base..base + S4_TCP_PAYLOAD], 0, IO_TIMEOUT_MS);
        assert(sok);
        let rok = seagull_tcp::recv_exact(c, g_s4_tcp_cli_rx[base..base + S4_TCP_PAYLOAD], IO_TIMEOUT_MS);
        assert(rok);
        for i in S4_TCP_PAYLOAD {
            assert(g_s4_tcp_cli_rx[base + i] == g_s4_tcp_cli_tx[base + i]);
        }
    }
    g_s4_tcp_cli_done += 1;
    return true;
}

coro fn s4_udp_server(srv_fd: i32, cli_port: u16) -> bool resume seagull::Event {
    var expected: u32 = 0;
    var pbuf: u8[8] = [0; 8];

    while expected < S4_UDP_PKTS {
        g_s4_udp_srv_meta = zero_meta();
        var rf = seagull_udp::recv_dgram { srv_fd, false, IO_TIMEOUT_MS, g_s4_udp_srv_meta };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, ok = result(rf);
        assert(ok);
        assert(seagull::addr_port(g_s4_udp_srv_meta.peer) == cli_port);

        let nseg = seagull_udp::dgram_gro_count(g_s4_udp_srv_meta);
        var reply_pending = false;
        var reply_seq: u32 = 0;
        let peer = g_s4_udp_srv_meta.peer;

        for s in nseg {
            let off, slen = seagull_udp::dgram_gro_segment(g_s4_udp_srv_meta, s);
            assert(slen == 4);
            let n = seagull::rx_read(seagull::reactor.ring, rx_id, off, pbuf[..4]);
            assert(n == 4);
            let seq = decode_u32_le(pbuf[..4]);
            assert(seq == expected);
            if (seq % S4_UDP_BURST) == (S4_UDP_BURST - 1) {
                reply_pending = true;
                reply_seq = seq;
            }
            expected += 1;
            g_s4_udp_srv_got += 1;
        }
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;

        if reply_pending {
            encode_u32_le(reply_seq, g_s4_udp_srv_tx[..]);
            let sent = seagull_udp::send_dgram_bytes(
                srv_fd, false, g_s4_udp_srv_tx[..], peer, seagull::OptIp.None, 0, 0, 0, IO_TIMEOUT_MS,
            );
            assert(sent);
        }
    }
    g_s4_udp_srv_done = true;
    return true;
}

coro fn s4_udp_client(cli_fd: i32, srv_port: u16) -> bool resume seagull::Event {
    let yok = seagull::yield_now();
    assert(yok);
    let dst = seagull::addr_loopback_v4(srv_port);
    var rbuf: u8[8] = [0; 8];
    var seq: u32 = 0;

    while seq < S4_UDP_PKTS {
        var sent: u32 = 0;
        while sent < S4_UDP_BURST && seq < S4_UDP_PKTS {
            encode_u32_le(seq, g_s4_udp_cli_tx[..]);
            let sok = seagull_udp::send_dgram_bytes(
                cli_fd, false, g_s4_udp_cli_tx[..], dst, seagull::OptIp.None, 0, 0, 0, IO_TIMEOUT_MS,
            );
            assert(sok);
            seq += 1;
            sent += 1;
        }
        g_s4_udp_cli_meta = zero_meta();
        var rf = seagull_udp::recv_dgram { cli_fd, false, IO_TIMEOUT_MS, g_s4_udp_cli_meta };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, rok = result(rf);
        assert(rok);
        assert(g_s4_udp_cli_meta.payload_len == 4);
        let n = seagull::rx_read(
            seagull::reactor.ring, rx_id, g_s4_udp_cli_meta.payload_offset, rbuf[..4],
        );
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        assert(n == 4);
        assert(decode_u32_le(rbuf[..4]) == seq - 1);
        g_s4_udp_replies += 1;
    }
    g_s4_udp_cli_done = true;
    return true;
}

coro fn s4_disk_worker(fd: i32, fixed: bool) -> bool resume seagull::Event {
    let ring = seagull::reactor.ring;
    let raw_id = seagull::dma_alloc(ring);
    if raw_id < 0 {
        g_s4_disk_ok = false;
        g_s4_disk_done = true;
        return false;
    }
    let dma_id = raw_id as u16;

    for iter in S4_DISK_ITERS {
        let off = (iter as u64) * (S4_DISK_BLOCK as u64);
        for i in S4_DISK_BLOCK {
            g_s4_disk_tx[i] = (((iter as i64) * 71 + i * 29 + 5) & 0xFF) as u8;
            g_s4_disk_rx[i] = 0;
        }
        assert(seagull::dma_write(ring, dma_id, 0, g_s4_disk_tx[..]) == S4_DISK_BLOCK);
        let wrote = d::dma_write_op(fd, fixed, dma_id, off, S4_DISK_BLOCK as u32, d::IO_CLASS_FLUSH);
        if wrote != S4_DISK_BLOCK {
            seagull::dma_free(ring, dma_id);
            g_s4_disk_ok = false;
            g_s4_disk_done = true;
            return false;
        }
        if !d::dma_fsync(fd, fixed, true, d::IO_CLASS_FLUSH) {
            seagull::dma_free(ring, dma_id);
            g_s4_disk_ok = false;
            g_s4_disk_done = true;
            return false;
        }
        // Clear DMA buffer before readback so stale bytes cannot mask a read bug.
        assert(seagull::dma_write(ring, dma_id, 0, g_s4_disk_rx[..]) == S4_DISK_BLOCK);
        let got = d::dma_read_op(fd, fixed, dma_id, off, S4_DISK_BLOCK as u32, d::IO_CLASS_HOT_READ);
        if got != S4_DISK_BLOCK {
            seagull::dma_free(ring, dma_id);
            g_s4_disk_ok = false;
            g_s4_disk_done = true;
            return false;
        }
        assert(seagull::dma_read(ring, dma_id, 0, g_s4_disk_rx[..]) == S4_DISK_BLOCK);
        for i in S4_DISK_BLOCK {
            assert(g_s4_disk_rx[i] == g_s4_disk_tx[i]);
        }
    }

    seagull::dma_free(ring, dma_id);
    g_s4_disk_ok = true;
    g_s4_disk_done = true;
    return true;
}

const S4_KIND_NONE:    u8 = 0;
const S4_KIND_TCP_SRV: u8 = 1;
const S4_KIND_TCP_CLI: u8 = 2;
const S4_KIND_UDP_SRV: u8 = 3;
const S4_KIND_UDP_CLI: u8 = 4;
const S4_KIND_DISK:    u8 = 5;

var s4_tcp_srv_frames: slot_pool<s4_tcp_server>  = slot_pool<s4_tcp_server>  { .. };
var s4_tcp_cli_frames: slot_pool<s4_tcp_client>  = slot_pool<s4_tcp_client>  { .. };
var s4_udp_srv_frames: slot_pool<s4_udp_server>  = slot_pool<s4_udp_server>  { .. };
var s4_udp_cli_frames: slot_pool<s4_udp_client>  = slot_pool<s4_udp_client>  { .. };
var s4_disk_frames:    slot_pool<s4_disk_worker> = slot_pool<s4_disk_worker> { .. };

struct S4Slot {
    kind:    u8,
    tcp_srv: linear s4_tcp_server&<u32 in s4_tcp_srv_frames.items>?,
    tcp_cli: linear s4_tcp_client&<u32 in s4_tcp_cli_frames.items>?,
    udp_srv: linear s4_udp_server&<u32 in s4_udp_srv_frames.items>?,
    udp_cli: linear s4_udp_client&<u32 in s4_udp_cli_frames.items>?,
    disk:    linear s4_disk_worker&<u32 in s4_disk_frames.items>?,
}

var s4_slots: S4Slot[>..] = [];

fn s4_ensure_slot(slot: u32) {
    while s4_slots.len <= slot {
        s4_slots.push(S4Slot {
            kind: S4_KIND_NONE,
            tcp_srv: null,
            tcp_cli: null,
            udp_srv: null,
            udp_cli: null,
            disk: null,
        });
    }
}

fn s4_release_slot(slot: u32) {
    if slot >= s4_slots.len { return; }
    let e .= s4_slots[slot];
    let ts = take(e.tcp_srv);
    if ts { s4_tcp_srv_frames.release(ts); }
    let tc = take(e.tcp_cli);
    if tc { s4_tcp_cli_frames.release(tc); }
    let us = take(e.udp_srv);
    if us { s4_udp_srv_frames.release(us); }
    let uc = take(e.udp_cli);
    if uc { s4_udp_cli_frames.release(uc); }
    let dk = take(e.disk);
    if dk { s4_disk_frames.release(dk); }
    e.kind = S4_KIND_NONE;
}

fn s4_on_accept(fd: i32, more: bool) {
    if fd >= 0 {
        let _ = seagull::tcp_configure_accepted(fd);
        let lane = g_s4_tcp_accepted % S4_TCP_CONNS;
        g_s4_tcp_accepted += 1;
        let slot = seagull::task_alloc(g_s4_lat_gid);
        s4_ensure_slot(slot);
        let c_lin = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(0));
        let f = s4_tcp_srv_frames.take(s4_tcp_server { c_lin, lane });
        seagull::task_attach_conn(slot, c_lin);
        let prev = replace(s4_slots[slot].tcp_srv, f);
        if prev { s4_tcp_srv_frames.release(prev); }
        s4_slots[slot].kind = S4_KIND_TCP_SRV;
        seagull::task_wake(slot, seagull::Event.Started);
    }
    if !more && g_s4_tcp_accepted < S4_TCP_CONNS && g_s4_listen_fd >= 0 {
        assert(seagull_tcp::tcp_arm_accept(g_s4_listen_fd, false, true) == 0);
    }
}

fn s4_on_step(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot >= s4_slots.len { return seagull::Wait.Yield, false; }
    let kind = s4_slots[slot].kind;
    if kind == S4_KIND_TCP_SRV {
        let f .= s4_slots[slot].tcp_srv;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more { s4_release_slot(slot); return seagull::Wait.Yield, false; }
        return w, true;
    }
    if kind == S4_KIND_TCP_CLI {
        let f .= s4_slots[slot].tcp_cli;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more { s4_release_slot(slot); return seagull::Wait.Yield, false; }
        return w, true;
    }
    if kind == S4_KIND_UDP_SRV {
        let f .= s4_slots[slot].udp_srv;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more { s4_release_slot(slot); return seagull::Wait.Yield, false; }
        return w, true;
    }
    if kind == S4_KIND_UDP_CLI {
        let f .= s4_slots[slot].udp_cli;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more { s4_release_slot(slot); return seagull::Wait.Yield, false; }
        return w, true;
    }
    if kind == S4_KIND_DISK {
        let f .= s4_slots[slot].disk;
        guard f else { return seagull::Wait.Yield, false; }
        let w, more = resume(f, ev);
        if !more { s4_release_slot(slot); return seagull::Wait.Yield, false; }
        return w, true;
    }
    return seagull::Wait.Yield, false;
}

fn run_scenario_4() {
    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 256;
    cfg.rx_count = 128;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 128;
    cfg.tx_small_size = 4096;
    cfg.tx_large_count = 16;
    cfg.tx_large_size = 16384;
    cfg.dma_count = 16;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 64;
    cfg.enable_latency_ring = true;
    cfg.enable_poll_ring = false;
    assert(seagull::reactor_init(cfg));

    g_s4_lat_gid = seagull::sched_create_group(1000, seagull::Latency.Matters { budget_us: 250 });
    assert(g_s4_lat_gid != 255);
    assert(seagull::sched_group_uses_latency_ring(g_s4_lat_gid));

    g_s4_tcp_accepted = 0;
    g_s4_tcp_srv_done = 0;
    g_s4_tcp_cli_done = 0;
    g_s4_udp_srv_got = 0;
    g_s4_udp_replies = 0;
    g_s4_udp_srv_done = false;
    g_s4_udp_cli_done = false;
    g_s4_disk_done = false;
    g_s4_disk_ok = false;

    // 4a. Setup TCP listener
    g_s4_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(0), 128, false, false);
    assert(g_s4_listen_fd >= 0);
    let tcp_p = seagull::sock_local_port(g_s4_listen_fd);
    assert(tcp_p > 0);
    g_s4_tcp_port = tcp_p as u16;
    assert(seagull_tcp::tcp_arm_accept(g_s4_listen_fd, false, true) == 0);

    // 4b. Setup UDP sockets
    let udp_srv_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, false);
    let udp_cli_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, false);
    assert(udp_srv_fd >= 0 && udp_cli_fd >= 0);
    let udp_srv_p = seagull::sock_local_port(udp_srv_fd);
    let udp_cli_p = seagull::sock_local_port(udp_cli_fd);
    assert(udp_srv_p > 0 && udp_cli_p > 0);

    // 4c. Setup O_DIRECT disk file
    let disk_path = "/tmp/seagull_runtime_stress_disk.bin";
    let disk_fd, disk_fixed = d::dma_open(disk_path, true, true, true, true);
    assert(disk_fd >= 0);

    // Launch all 3 workloads concurrently on the same single-shard reactor!
    // UDP server + client on Latency.Matters group
    {
        let uslot = seagull::task_alloc(g_s4_lat_gid);
        s4_ensure_slot(uslot);
        let usf = s4_udp_srv_frames.take(s4_udp_server { udp_srv_fd, udp_cli_p as u16 });
        let prev = replace(s4_slots[uslot].udp_srv, usf);
        if prev { s4_udp_srv_frames.release(prev); }
        s4_slots[uslot].kind = S4_KIND_UDP_SRV;
        seagull::task_wake(uslot, seagull::Event.Started);

        let cslot = seagull::task_alloc(g_s4_lat_gid);
        s4_ensure_slot(cslot);
        let ucf = s4_udp_cli_frames.take(s4_udp_client { udp_cli_fd, udp_srv_p as u16 });
        let prev2 = replace(s4_slots[cslot].udp_cli, ucf);
        if prev2 { s4_udp_cli_frames.release(prev2); }
        s4_slots[cslot].kind = S4_KIND_UDP_CLI;
        seagull::task_wake(cslot, seagull::Event.Started);
    }

    // 4 concurrent TCP echo clients on Latency.Matters group
    for lane in S4_TCP_CONNS {
        let slot = seagull::task_alloc(g_s4_lat_gid);
        s4_ensure_slot(slot);
        let cf = s4_tcp_cli_frames.take(s4_tcp_client { slot, g_s4_tcp_port, lane });
        let prev = replace(s4_slots[slot].tcp_cli, cf);
        if prev { s4_tcp_cli_frames.release(prev); }
        s4_slots[slot].kind = S4_KIND_TCP_CLI;
        seagull::task_wake(slot, seagull::Event.Started);
    }

    // O_DIRECT Disk worker on group 0 (HotRead routes to latency_ring, Flush/fsync on main_ring)
    {
        let dslot = seagull::task_alloc(0);
        s4_ensure_slot(dslot);
        let df = s4_disk_frames.take(s4_disk_worker { disk_fd, disk_fixed });
        let prev = replace(s4_slots[dslot].disk, df);
        if prev { s4_disk_frames.release(prev); }
        s4_slots[dslot].kind = S4_KIND_DISK;
        seagull::task_wake(dslot, seagull::Event.Started);
    }

    let deadline = seagull::now_ns() + GUARD_NS;
    while g_s4_tcp_cli_done < S4_TCP_CONNS
       || g_s4_tcp_srv_done < S4_TCP_CONNS
       || !g_s4_udp_srv_done
       || !g_s4_udp_cli_done
       || !g_s4_disk_done {
        let _ = seagull::reactor_poll_once(true, s4_on_accept, s4_on_step, noop_smp);
        assert(seagull::now_ns() < deadline);
    }

    let _ = seagull::submit_cancel(
        seagull::reactor.ring,
        seagull::RING_MAIN,
        seagull::pack_ud(0, seagull::OP_ACCEPT, 0),
        seagull::pack_ud(0, seagull::OP_CANCEL, 0),
    );
    pump_drain(6, s4_on_accept, s4_on_step);

    for i in s4_slots.len {
        s4_release_slot(i as u32);
    }

    seagull::close_sync(g_s4_listen_fd);
    g_s4_listen_fd = -1;
    seagull::close_sync(udp_srv_fd);
    seagull::close_sync(udp_cli_fd);
    d::dma_close(disk_fd, disk_fixed);
    assert(seagull::file_unlink_raw(disk_path) == 0);

    assert(g_s4_tcp_accepted == S4_TCP_CONNS);
    assert(g_s4_tcp_srv_done == S4_TCP_CONNS);
    assert(g_s4_tcp_cli_done == S4_TCP_CONNS);
    assert(g_s4_udp_srv_got == S4_UDP_PKTS);
    assert(g_s4_udp_replies == S4_UDP_PKTS / S4_UDP_BURST);
    assert(g_s4_disk_ok);
    assert(seagull::sched_group_run_ns(g_s4_lat_gid) > 0);
    assert(s4_tcp_srv_frames.items.len - s4_tcp_srv_frames.free_slots.len == 0);
    assert(s4_tcp_cli_frames.items.len - s4_tcp_cli_frames.free_slots.len == 0);
    assert(s4_udp_srv_frames.items.len - s4_udp_srv_frames.free_slots.len == 0);
    assert(s4_udp_cli_frames.items.len - s4_udp_cli_frames.free_slots.len == 0);
    assert(s4_disk_frames.items.len - s4_disk_frames.free_slots.len == 0);

    let ring = seagull::reactor.ring;
    assert_zero_leaks(ring);
    seagull::reactor_shutdown();

    print("  [ok] Scenario 4: mixed TCP + UDP + 4KiB O_DIRECT Disk on latency_ring + Latency.Matters, zero leaks");
}

fn main() {
    print("Running seagull live io_uring runtime stress & zero-leak audit...");
    run_scenario_1();
    run_scenario_2();
    run_scenario_3();
    run_scenario_4();
    print("ALL RUNTIME STRESS TESTS PASSED");
}
