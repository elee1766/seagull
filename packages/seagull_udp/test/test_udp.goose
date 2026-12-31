// End-to-end tests for seagull_udp on seagull's real io_uring reactor:
//   1. Dual-stack/IPv4 udp_bind (quic_opts=true) + sock_local_port + CID BPF filter
//   2. ECN=2 (ECT0) datagram send/recv, peer/local_ip/ecn/payload checks, and echo
//   3. UDP_GSO burst (gso_size=600, 1800 bytes -> 3 x 600-byte segments)
//   4. Pure sans-I/O dgram_gro_count / dgram_gro_segment math on synthetic DgramMeta
import std;
import seagull     from "../../seagull";
import seagull_udp from "..";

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

// ---- Test 4: Pure sans-I/O GRO segment helpers ----
fn test_gro_helpers() {
    // Single non-GRO datagram (gro_size == 0)
    var m0 = zero_meta();
    m0.gro_size = 0;
    m0.payload_offset = 192;
    m0.payload_len = 13;
    assert(seagull_udp::dgram_gro_count(m0) == 1);
    let o0, l0 = seagull_udp::dgram_gro_segment(m0, 0);
    assert(o0 == 192 && l0 == 13);
    let o0_oob, l0_oob = seagull_udp::dgram_gro_segment(m0, 1);
    assert(o0_oob == 205 && l0_oob == 0);

    // Empty non-GRO datagram (gro_size == 0, payload_len == 0)
    var m_empty = zero_meta();
    m_empty.gro_size = 0;
    m_empty.payload_offset = 192;
    m_empty.payload_len = 0;
    assert(seagull_udp::dgram_gro_count(m_empty) == 1);
    let oe, le = seagull_udp::dgram_gro_segment(m_empty, 0);
    assert(oe == 192 && le == 0);

    // Exact multiple GRO: 3 x 600 = 1800 bytes
    var m1 = zero_meta();
    m1.gro_size = 600;
    m1.payload_offset = 192;
    m1.payload_len = 1800;
    assert(seagull_udp::dgram_gro_count(m1) == 3);
    let a0, la0 = seagull_udp::dgram_gro_segment(m1, 0);
    let a1, la1 = seagull_udp::dgram_gro_segment(m1, 1);
    let a2, la2 = seagull_udp::dgram_gro_segment(m1, 2);
    let a3, la3 = seagull_udp::dgram_gro_segment(m1, 3);
    assert(a0 == 192  && la0 == 600);
    assert(a1 == 792  && la1 == 600);
    assert(a2 == 1392 && la2 == 600);
    assert(a3 == 1992 && la3 == 0);

    // Trailing partial GRO segment: 1200 + 1200 + 600 = 3000 bytes
    var m2 = zero_meta();
    m2.gro_size = 1200;
    m2.payload_offset = 160;
    m2.payload_len = 3000;
    assert(seagull_udp::dgram_gro_count(m2) == 3);
    let b0, lb0 = seagull_udp::dgram_gro_segment(m2, 0);
    let b1, lb1 = seagull_udp::dgram_gro_segment(m2, 1);
    let b2, lb2 = seagull_udp::dgram_gro_segment(m2, 2);
    let b3, lb3 = seagull_udp::dgram_gro_segment(m2, 3);
    assert(b0 == 160  && lb0 == 1200);
    assert(b1 == 1360 && lb1 == 1200);
    assert(b2 == 2560 && lb2 == 600);
    assert(b3 == 3160 && lb3 == 0);

    // 1-byte trailing GRO segment: 1200 + 1 = 1201 bytes
    var m3 = zero_meta();
    m3.gro_size = 1200;
    m3.payload_offset = 100;
    m3.payload_len = 1201;
    assert(seagull_udp::dgram_gro_count(m3) == 2);
    let c0, lc0 = seagull_udp::dgram_gro_segment(m3, 0);
    let c1, lc1 = seagull_udp::dgram_gro_segment(m3, 1);
    assert(c0 == 100  && lc0 == 1200);
    assert(c1 == 1300 && lc1 == 1);

    // Zero-length with gro_size > 0 + large seg_idx overflow guard
    var m4 = zero_meta();
    m4.gro_size = 600;
    m4.payload_offset = 192;
    m4.payload_len = 0;
    assert(seagull_udp::dgram_gro_count(m4) == 0);
    let d0, ld0 = seagull_udp::dgram_gro_segment(m4, 0);
    let d_hi, ld_hi = seagull_udp::dgram_gro_segment(m1, 100000000);
    assert(d0 == 192 && ld0 == 0);
    assert(d_hi == 1992 && ld_hi == 0);

    print("  [ok] dgram_gro_count & dgram_gro_segment");
}

// ---- Test 2 & 3 coroutines ----
var ping_srv_meta: seagull::DgramMeta = zero_meta();
var ping_cli_meta: seagull::DgramMeta = zero_meta();
var gso_srv_meta:  seagull::DgramMeta = zero_meta();
var gso_tx_burst:  u8[1800]           = [0; 1800];

coro fn ping_server(srv_fd: i32, expect_cli_port: u16) -> bool resume seagull::Event {
    ping_srv_meta = zero_meta();
    var rf = seagull_udp::recv_dgram { srv_fd, false, 2000, ping_srv_meta };
    var ev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, ev);
        guard more else { break; }
        ev = yield w;
    }
    let rx_id, ok = result(rf);
    assert(ok);

    // Verify peer address & port
    match ping_srv_meta.peer {
        V4 v => {
            assert(v.ip[0] == 127 && v.ip[1] == 0 && v.ip[2] == 0 && v.ip[3] == 1);
            assert(v.port == expect_cli_port);
        },
        V6 => { assert(false); },
    }
    // Verify PKTINFO local_ip
    match ping_srv_meta.local_ip {
        V4 l => {
            assert(l.ip[0] == 127 && l.ip[1] == 0 && l.ip[2] == 0 && l.ip[3] == 1);
        },
        _ => { assert(false); },
    }
    // Verify ECN == 2 (ECT0)
    assert(ping_srv_meta.ecn == 2);

    let expect_msg = "quic-ecn-ping";
    assert(ping_srv_meta.payload_len == expect_msg.len as u32);
    var payload: u8[64] = [0; 64];
    let n = seagull::rx_read(seagull::reactor.ring, rx_id, ping_srv_meta.payload_offset, payload[..ping_srv_meta.payload_len]);
    assert(n == expect_msg.len as i32);
    assert(payload[..ping_srv_meta.payload_len] == expect_msg[..]);
    seagull::rx_recycle(seagull::reactor.ring, rx_id);

    // Echo payload back to meta.peer using send_dgram (preserving local_ip & ECN)
    let raw_tx = seagull::tx_alloc(seagull::reactor.ring, false);
    assert(raw_tx >= 0);
    let tx_id = raw_tx as u16;
    let wlen = seagull::tx_write(seagull::reactor.ring, tx_id, 0, payload[..ping_srv_meta.payload_len]);
    assert(wlen == ping_srv_meta.payload_len as i32);
    let sent = seagull_udp::send_dgram(
        srv_fd, false, tx_id, ping_srv_meta.payload_len,
        ping_srv_meta.peer, ping_srv_meta.local_ip, ping_srv_meta.ecn, 0, 0, 2000,
    );
    seagull::tx_free(seagull::reactor.ring, tx_id);
    assert(sent);
    return true;
}

coro fn ping_client(cli_fd: i32, srv_port: u16) -> bool resume seagull::Event {
    let msg = "quic-ecn-ping";
    let sent = seagull_udp::send_dgram_bytes(
        cli_fd, false, msg[..],
        seagull::addr_loopback_v4(srv_port),
        seagull::OptIp.None,
        2, // ECT0
        0,
        0,
        2000,
    );
    assert(sent);

    ping_cli_meta = zero_meta();
    var rf = seagull_udp::recv_dgram { cli_fd, false, 2000, ping_cli_meta };
    var ev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, ev);
        guard more else { break; }
        ev = yield w;
    }
    let rx_id, ok = result(rf);
    assert(ok);
    assert(seagull::addr_port(ping_cli_meta.peer) == srv_port);
    assert(ping_cli_meta.ecn == 2);
    assert(ping_cli_meta.payload_len == msg.len as u32);

    var echo_buf: u8[64] = [0; 64];
    let n = seagull::rx_read(seagull::reactor.ring, rx_id, ping_cli_meta.payload_offset, echo_buf[..ping_cli_meta.payload_len]);
    assert(n == msg.len as i32);
    assert(echo_buf[..ping_cli_meta.payload_len] == msg[..]);
    seagull::rx_recycle(seagull::reactor.ring, rx_id);
    return true;
}

coro fn gso_server(srv_fd: i32, expect_cli_port: u16) -> bool resume seagull::Event {
    var got_bytes: u32 = 0;
    var got_segments: u32 = 0;
    var recv_buf: u8[1800] = [0; 1800];

    while got_bytes < 1800 {
        gso_srv_meta = zero_meta();
        var rf = seagull_udp::recv_dgram { srv_fd, false, 2000, gso_srv_meta };
        var ev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, ev);
            guard more else { break; }
            ev = yield w;
        }
        let rx_id, ok = result(rf);
        assert(ok);
        assert(seagull::addr_port(gso_srv_meta.peer) == expect_cli_port);

        let nseg = seagull_udp::dgram_gro_count(gso_srv_meta);
        assert(nseg >= 1);
        for s in nseg {
            let off, slen = seagull_udp::dgram_gro_segment(gso_srv_meta, s);
            assert(slen == 600);
            assert(got_bytes + slen <= 1800);
            let r = seagull::rx_read(
                seagull::reactor.ring, rx_id, off,
                recv_buf[got_bytes..(got_bytes + slen)],
            );
            assert(r == slen as i32);
            got_bytes += slen;
            got_segments += 1;
        }
        seagull::rx_recycle(seagull::reactor.ring, rx_id);
    }

    assert(got_bytes == 1800);
    assert(got_segments == 3);
    for i in 600 {
        assert(recv_buf[i] == 0xA0);
        assert(recv_buf[600 + i] == 0xA1);
        assert(recv_buf[1200 + i] == 0xA2);
    }
    return true;
}

coro fn gso_client(cli_fd: i32, srv_port: u16) -> bool resume seagull::Event {
    let sent = seagull_udp::send_dgram_bytes(
        cli_fd, false, gso_tx_burst[..],
        seagull::addr_loopback_v4(srv_port),
        seagull::OptIp.None,
        0,
        600, // UDP_SEGMENT GSO stride -> 3 x 600-byte datagrams
        0,
        2000,
    );
    assert(sent);
    return true;
}

// ---- Reactor callbacks ----
fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

var p_srv_slot: u32 = 0;
var p_cli_slot: u32 = 0;
var p_srv_frame: ping_server = ping_server { 0, 0 };
var p_cli_frame: ping_client = ping_client { 0, 0 };
var p_srv_done: bool = false;
var p_cli_done: bool = false;

fn step_ping(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot == p_srv_slot {
        let w, more = resume(p_srv_frame, ev);
        if !more {
            assert(result(p_srv_frame));
            p_srv_done = true;
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    assert(slot == p_cli_slot);
    let w, more = resume(p_cli_frame, ev);
    if !more {
        assert(result(p_cli_frame));
        p_cli_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

var g_srv_slot: u32 = 0;
var g_cli_slot: u32 = 0;
var g_srv_frame: gso_server = gso_server { 0, 0 };
var g_cli_frame: gso_client = gso_client { 0, 0 };
var g_srv_done: bool = false;
var g_cli_done: bool = false;

fn step_gso(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot == g_srv_slot {
        let w, more = resume(g_srv_frame, ev);
        if !more {
            assert(result(g_srv_frame));
            g_srv_done = true;
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    assert(slot == g_cli_slot);
    let w, more = resume(g_cli_frame, ev);
    if !more {
        assert(result(g_cli_frame));
        g_cli_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn cancel_recvmsg(slot: u32, gen: u32) {
    let target_ud = seagull::pack_ud(gen, seagull::OP_RECVMSG, slot);
    let _ = seagull::submit_cancel(
        seagull::reactor.ring, seagull::RING_MAIN,
        target_ud, seagull::pack_ud(0, seagull::OP_CANCEL, 0),
    );
}

fn test_udp_loopback() {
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

    // 1. Bind server + client UDP sockets with quic_opts=true and query bound ports
    let srv_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, true);
    let cli_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0), false, true);
    assert(srv_fd >= 0 && cli_fd >= 0);

    let srv_port_i = seagull::sock_local_port(srv_fd);
    let cli_port_i = seagull::sock_local_port(cli_fd);
    assert(srv_port_i > 0 && cli_port_i > 0);
    let srv_port = srv_port_i as u16;
    let cli_port = cli_port_i as u16;

    // Verify default-arg SO_REUSEPORT bind + QUIC CID BPF filter attachment
    let bpf_fd = seagull_udp::udp_bind(seagull::addr_loopback_v4(0));
    assert(bpf_fd >= 0);
    assert(seagull_udp::udp_attach_cid_filter(bpf_fd, 4, 1) == 0);
    seagull::close_sync(bpf_fd);
    print("  [ok] udp_bind + sock_local_port + udp_attach_cid_filter");

    // 2. ECN=2 (ECT0) send/recv + echo round-trip
    p_srv_done = false;
    p_cli_done = false;
    p_srv_slot = seagull::task_alloc(0);
    let p_srv_gen = seagull::task_meta[p_srv_slot].gen;
    p_srv_frame = ping_server { srv_fd, cli_port };

    p_cli_slot = seagull::task_alloc(0);
    let p_cli_gen = seagull::task_meta[p_cli_slot].gen;
    p_cli_frame = ping_client { cli_fd, srv_port };

    let t_ping = seagull::now_ns();
    seagull::task_wake(p_srv_slot, seagull::Event.Started);
    seagull::task_wake(p_cli_slot, seagull::Event.Started);
    while !p_srv_done || !p_cli_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_ping, noop_smp);
        assert(seagull::now_ns() - t_ping < 5_000_000_000);
    }

    // Cancel lingering multishot RECVMSG SQEs from phase 2 before phase 3
    cancel_recvmsg(p_srv_slot, p_srv_gen);
    cancel_recvmsg(p_cli_slot, p_cli_gen);
    let _ = seagull::ring_submit(seagull::reactor.ring, seagull::RING_MAIN);
    let _ = seagull::reactor_poll_once(false, noop_accept, step_ping, noop_smp);

    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    print("  [ok] ECN=2 (ECT0) + PKTINFO + echo round-trip");

    // 3. UDP_GSO burst (gso_size=600, 1800 bytes -> 3 x 600-byte segments)
    for i in 600 {
        gso_tx_burst[i]        = 0xA0;
        gso_tx_burst[600 + i]  = 0xA1;
        gso_tx_burst[1200 + i] = 0xA2;
    }

    g_srv_done = false;
    g_cli_done = false;
    g_srv_slot = seagull::task_alloc(0);
    let g_srv_gen = seagull::task_meta[g_srv_slot].gen;
    g_srv_frame = gso_server { srv_fd, cli_port };

    g_cli_slot = seagull::task_alloc(0);
    g_cli_frame = gso_client { cli_fd, srv_port };

    let t_gso = seagull::now_ns();
    seagull::task_wake(g_srv_slot, seagull::Event.Started);
    seagull::task_wake(g_cli_slot, seagull::Event.Started);
    while !g_srv_done || !g_cli_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_gso, noop_smp);
        assert(seagull::now_ns() - t_gso < 5_000_000_000);
    }

    cancel_recvmsg(g_srv_slot, g_srv_gen);
    let _ = seagull::ring_submit(seagull::reactor.ring, seagull::RING_MAIN);
    let _ = seagull::reactor_poll_once(false, noop_accept, step_gso, noop_smp);

    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    print("  [ok] UDP_GSO 3 x 600-byte burst (1800 bytes)");

    seagull::close_sync(srv_fd);
    seagull::close_sync(cli_fd);
    seagull::reactor_shutdown();
}

fn main() {
    assert(seagull_udp::DEFAULT_MTU == 1200);
    test_gro_helpers();
    test_udp_loopback();
    print("ALL UDP TESTS PASSED");
}
