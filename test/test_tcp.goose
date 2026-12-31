// End-to-end loopback test suite for seagull_tcp over a real single-shard
// seagull io_uring reactor (both server and client coroutines on the same shard).
import std;
import os;
import slot_pool;
import seagull from "..";
import seagull.tcp;

const TEST_TIMEOUT_MS: u32 = 5000;
const SPLICE_SIZE:     i64 = 16384;
const LARGE_ECHO_SIZE: i64 = 6000;

const SPLIT_SEG2: u8[17] = [
    '\r', '\n', 'T', 'R', 'A', 'I', 'L', 'I', 'N', 'G', '_', 'E', 'X', 'A', 'C', 'T', 0xAC,
];
const SPLIT_SEG3: u8[1] = [0x02];

// ---- Shared per-shard test state & stable scratch buffers ----
var g_listen_fd:  i32 = -1;
var g_port:       u16 = 0;
var g_splice_fd:  i32 = -1;
var g_test_stage: i32 = 0; // 1=echo, 2=framing, 3=send_iov, 4=splice
var g_srv_done:   bool = false;
var g_cli_done:   bool = false;
var g_srv_ok:     bool = false;
var g_cli_ok:     bool = false;

// Stable buffers (keeps coroutine frames tiny and non-self-referential).
var g_srv_buf:     u8[8192]  = [0; 8192];
var g_cli_buf:     u8[16384] = [0; 16384];
var g_cli_payload: u8[8192]  = [0; 8192];
var g_cli_varints: u8[128]   = [0; 128];
var g_cli_vlen:    i64       = 0;

// ---- Pure sans-I/O VarInt unit tests ----
fn test_varint_sans_io() {
    let cases: i32[9] = [0, 1, 127, 128, 255, 25565, 2097151, 2147483647, -1];
    var buf: u8[>..] = [];
    for v in cases {
        seagull_tcp::encode_varint(v, buf);
    }
    seagull_tcp::encode_varint(-2147483648, buf);

    var pos: i64 = 0;
    for v in cases {
        let got, ok = seagull_tcp::decode_varint(buf[..], pos);
        assert(ok && got == v);
    }
    let got_min, ok_min = seagull_tcp::decode_varint(buf[..], pos);
    assert(ok_min && got_min == -2147483648);
    assert(pos == buf.len);

    // Reject 6-byte overflowing VarInt cleanly.
    let bad: u8[6] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    var bad_pos: i64 = 0;
    let _, bad_ok = seagull_tcp::decode_varint(bad[..], bad_pos);
    assert(!bad_ok && bad_pos == 0);
    print("  [ok] sans-I/O VarInt codec (including min/max/negative & overflow)");
}

// ---- Server coroutine handling all 4 test stages ----
coro fn server_handler(
    c: seagull::Conn&,
    stage: i32,
) -> bool resume seagull::Event {
    if stage == 1 {
        // Test 1: TCP echo via recv_chunk + send_bytes until client closes.
        loop {
            var rf = seagull_tcp::recv_chunk { c, TEST_TIMEOUT_MS };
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
            let got = seagull::rx_read(c.ring, rx_id, 0, g_srv_buf[..n]);
            seagull::rx_recycle(c.ring, rx_id);
            seagull::shard_metrics.rx_recycled += 1;
            if got < 0 || (got as u32) != n {
                g_srv_ok = false;
                g_srv_done = true;
                return false;
            }
            let wok = seagull_tcp::send_bytes(c, g_srv_buf[..n], 0, TEST_TIMEOUT_MS);
            if !wok {
                g_srv_ok = false;
                g_srv_done = true;
                return false;
            }
        }
        g_srv_ok = true;
        g_srv_done = true;
        return true;
    }

    if stage == 2 {
        // Test 2: recv_until("\r\n\r\n") + recv_exact + recv_varint + split-packet residual.
        // 2a. Header terminated by "\r\n\r\n" (coalesced with body + varints + line).
        var u1 = seagull_tcp::recv_until { c, "\r\n\r\n", g_srv_buf[..], 512, TEST_TIMEOUT_MS };
        var ev1 = seagull::Event.Started;
        loop {
            let w, more = resume(u1, ev1);
            if !more { break; }
            ev1 = yield w;
        }
        let hlen, hok = result(u1);
        assert(hok);
        assert(g_srv_buf[..hlen] == "GET /test HTTP/1.1\r\nHost: localhost\r\n\r\n");

        // 2b. 12 exact body bytes drained from c.residual.
        let bok = seagull_tcp::recv_exact(c, g_srv_buf[..12], TEST_TIMEOUT_MS);
        assert(bok);
        assert(g_srv_buf[..12] == "BODY_PAYLOAD");

        // 2c. 5 LEB128 VarInts drained from c.residual.
        let want_v: i32[5] = [0, 300, 2147483647, -1, -2147483648];
        for i in 5 {
            var vf = seagull_tcp::recv_varint { c, TEST_TIMEOUT_MS };
            var vev = seagull::Event.Started;
            loop {
                let w, more = resume(vf, vev);
                if !more { break; }
                vev = yield w;
            }
            let val, vok = result(vf);
            assert(vok && val == want_v[i]);
        }

        // 2d. Trailing line "\n" drained from c.residual -> residual must return to 0 bytes!
        var u2 = seagull_tcp::recv_until { c, "\n", g_srv_buf[..], 128, TEST_TIMEOUT_MS };
        var ev2 = seagull::Event.Started;
        loop {
            let w, more = resume(u2, ev2);
            if !more { break; }
            ev2 = yield w;
        }
        let llen, lok = result(u2);
        assert(lok);
        assert(g_srv_buf[..llen] == "SECOND_LINE\n");
        assert(seagull::conn_residual_len(c) == 0);

        // Acknowledge first phase so client sends the split-delimiter sequence.
        let ack_ok = seagull_tcp::send_bytes(c, "ACK1", 0, TEST_TIMEOUT_MS);
        assert(ack_ok);

        // 2e. Split delimiter "\r\n\r\n" across two TCP segments + trailing residual.
        var u3 = seagull_tcp::recv_until { c, "\r\n\r\n", g_srv_buf[..], 128, TEST_TIMEOUT_MS };
        var ev3 = seagull::Event.Started;
        loop {
            let w, more = resume(u3, ev3);
            if !more { break; }
            ev3 = yield w;
        }
        let slen, sok = result(u3);
        assert(sok);
        assert(g_srv_buf[..slen] == "PART_A\r\n\r\n");

        // 2f. Exact tail preserved in residual after split delimiter, followed by
        // a 2-byte VarInt (300 = [0xAC, 0x02]) split across two TCP segments.
        let tok = seagull_tcp::recv_exact(c, g_srv_buf[..14], TEST_TIMEOUT_MS);
        assert(tok);
        assert(g_srv_buf[..14] == "TRAILING_EXACT");
        assert(seagull::conn_residual_len(c) == 1);

        var svf = seagull_tcp::recv_varint { c, TEST_TIMEOUT_MS };
        var svev = seagull::Event.Started;
        loop {
            let w, more = resume(svf, svev);
            if !more { break; }
            svev = yield w;
        }
        let sval, svok = result(svf);
        assert(svok && sval == 300);
        assert(seagull::conn_residual_len(c) == 0);

        let ok2 = seagull_tcp::send_bytes(c, "OK", 0, TEST_TIMEOUT_MS);
        assert(ok2);
        g_srv_ok = true;
        g_srv_done = true;
        return true;
    }

    if stage == 3 {
        // Test 3: send_iov scatter-gather (header in small TX1 + body in small TX2)
        // sent in a single SQE with MSG_MORE, followed by a flushing tail.
        let id1 = seagull::tx_alloc(c.ring, false);
        let id2 = seagull::tx_alloc(c.ring, false);
        assert(id1 >= 0 && id2 >= 0);
        let tx1 = id1 as u16;
        let tx2 = id2 as u16;

        assert(seagull::tx_write(c.ring, tx1, 0, "HDR:") == 4);
        assert(seagull::tx_write(c.ring, tx2, 0, "SCATTER_GATHER_BODY") == 19);
        assert(seagull::tx_iov_reset(c.ring, tx1) == 0);
        assert(seagull::tx_iov_push(c.ring, tx1, seagull_tcp::IOV_SRC_TX, tx1, 0, 4) == 0);
        assert(seagull::tx_iov_push(c.ring, tx1, seagull_tcp::IOV_SRC_TX, tx2, 0, 19) == 0);

        var sf = seagull_tcp::send_iov { c, tx1, seagull::SEND_F_MORE, TEST_TIMEOUT_MS };
        var sev = seagull::Event.Started;
        loop {
            let w, more = resume(sf, sev);
            if !more { break; }
            sev = yield w;
        }
        let sent, sok = result(sf);
        seagull::tx_free(c.ring, tx2);
        seagull::tx_free(c.ring, tx1);
        assert(sok && sent == 23);

        // Flush MSG_MORE with final 4-byte suffix.
        let eok = seagull_tcp::send_bytes(c, "_END", 0, TEST_TIMEOUT_MS);
        assert(eok);
        g_srv_ok = true;
        g_srv_done = true;
        return true;
    }

    if stage == 4 {
        // Test 4: zero-copy send_file_splice (16 KiB temp file -> TCP socket).
        assert(g_splice_fd >= 0);
        let ok = seagull_tcp::send_file_splice(c, g_splice_fd, false, 0, SPLICE_SIZE as u64, TEST_TIMEOUT_MS);
        assert(ok);
        g_srv_ok = true;
        g_srv_done = true;
        return true;
    }

    g_srv_done = true;
    return false;
}

// ---- Client coroutine driving each test stage ----
coro fn client_handler(
    slot: u32,
    port: u16,
    stage: i32,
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

    // Attach Conn to our reactor task slot so teardown closes fd cleanly.
    let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(port));
    assert(cid != seagull::CONN_NONE);
    let c .= seagull::conns[cid];
    seagull::task_attach_conn(slot, cid);

    if stage == 1 {
        // 1a. Small echo via send_bytes + recv_chunk.
        let msg = "hello seagull tcp!";
        let s1_ok = seagull_tcp::send_bytes(c, msg, 0, TEST_TIMEOUT_MS);
        assert(s1_ok);
        var rf = seagull_tcp::recv_chunk { c, TEST_TIMEOUT_MS };
        var rev = seagull::Event.Started;
        loop {
            let w, more = resume(rf, rev);
            if !more { break; }
            rev = yield w;
        }
        let rx_id, n, rok = result(rf);
        assert(rok && n == msg.len);
        let got = seagull::rx_read(c.ring, rx_id, 0, g_cli_buf[..n]);
        seagull::rx_recycle(c.ring, rx_id);
        seagull::shard_metrics.rx_recycled += 1;
        assert(got == msg.len);
        assert(g_cli_buf[..n] == msg);

        // 1b. Multi-chunk 6000-byte payload (> 4 KiB small TX) echo.
        for i in LARGE_ECHO_SIZE {
            g_cli_payload[i] = ((i * 31 + 7) & 0xFF) as u8;
        }
        let s2_ok = seagull_tcp::send_bytes(c, g_cli_payload[..LARGE_ECHO_SIZE], 0, TEST_TIMEOUT_MS);
        assert(s2_ok);
        let r2_ok = seagull_tcp::recv_exact(c, g_cli_buf[..LARGE_ECHO_SIZE], TEST_TIMEOUT_MS);
        assert(r2_ok);
        for i in LARGE_ECHO_SIZE {
            assert(g_cli_buf[i] == g_cli_payload[i]);
        }

        g_cli_ok = true;
        g_cli_done = true;
        return true;
    }

    if stage == 2 {
        // Build one coalesced framing burst: header + 12-byte body + 5 VarInts + line.
        var off: i64 = 0;
        let hdr = "GET /test HTTP/1.1\r\nHost: localhost\r\n\r\n";
        for i in hdr.len { g_cli_payload[off + i] = hdr[i]; }
        off += hdr.len;
        let body = "BODY_PAYLOAD";
        for i in body.len { g_cli_payload[off + i] = body[i]; }
        off += body.len;
        for i in g_cli_vlen { g_cli_payload[off + i] = g_cli_varints[i]; }
        off += g_cli_vlen;
        let line = "SECOND_LINE\n";
        for i in line.len { g_cli_payload[off + i] = line[i]; }
        off += line.len;

        let p1_ok = seagull_tcp::send_bytes(c, g_cli_payload[..off], 0, TEST_TIMEOUT_MS);
        assert(p1_ok);
        let a1_ok = seagull_tcp::recv_exact(c, g_cli_buf[..4], TEST_TIMEOUT_MS);
        assert(a1_ok);
        assert(g_cli_buf[..4] == "ACK1");

        // Send split delimiter + split 2-byte VarInt (300 = [0xAC, 0x02]) across TCP sends.
        let sp1_ok = seagull_tcp::send_bytes(c, "PART_A\r\n", 0, TEST_TIMEOUT_MS);
        assert(sp1_ok);
        let sl_ok = seagull::sleep_ms(5);
        assert(sl_ok);
        let sp2_ok = seagull_tcp::send_bytes(c, SPLIT_SEG2[..], 0, TEST_TIMEOUT_MS);
        assert(sp2_ok);
        let sl2_ok = seagull::sleep_ms(5);
        assert(sl2_ok);
        let sp3_ok = seagull_tcp::send_bytes(c, SPLIT_SEG3[..], 0, TEST_TIMEOUT_MS);
        assert(sp3_ok);

        let a2_ok = seagull_tcp::recv_exact(c, g_cli_buf[..2], TEST_TIMEOUT_MS);
        assert(a2_ok);
        assert(g_cli_buf[..2] == "OK");

        g_cli_ok = true;
        g_cli_done = true;
        return true;
    }

    if stage == 3 {
        let r3_ok = seagull_tcp::recv_exact(c, g_cli_buf[..27], TEST_TIMEOUT_MS);
        assert(r3_ok);
        assert(g_cli_buf[..27] == "HDR:SCATTER_GATHER_BODY_END");
        g_cli_ok = true;
        g_cli_done = true;
        return true;
    }

    if stage == 4 {
        let r4_ok = seagull_tcp::recv_exact(c, g_cli_buf[..SPLICE_SIZE], TEST_TIMEOUT_MS);
        assert(r4_ok);
        for i in SPLICE_SIZE {
            let want = ((i * 73 + 19) & 0xFF) as u8;
            assert(g_cli_buf[i] == want);
        }
        g_cli_ok = true;
        g_cli_done = true;
        return true;
    }

    g_cli_done = true;
    return false;
}

// ---- Per-slot coroutine frame registry (Design A: linear handles in slot_pools) ----
const KIND_NONE:   u8 = 0;
const KIND_SERVER: u8 = 1;
const KIND_CLIENT: u8 = 2;

var srv_frames: slot_pool<server_handler> = slot_pool<server_handler> { .. };
var cli_frames: slot_pool<client_handler> = slot_pool<client_handler> { .. };

struct SlotEntry {
    kind: u8,
    srv:  linear server_handler&<u32 in srv_frames.items>?,
    cli:  linear client_handler&<u32 in cli_frames.items>?,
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
    let _ = more;
    if fd < 0 { return; }
    let _ = seagull::tcp_configure_accepted(fd);
    let slot = seagull::task_alloc(0);
    ensure_slot_entry(slot);
    let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(0));
    assert(cid != seagull::CONN_NONE);
    let f = srv_frames.take(server_handler { seagull::conns[cid], g_test_stage });
    seagull::task_attach_conn(slot, cid);
    let prev = replace(slot_table[slot].srv, f);
    if prev { srv_frames.release(prev); }
    slot_table[slot].kind = KIND_SERVER;
    seagull::task_wake(slot, seagull::Event.Started);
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

fn run_stage(stage: i32, label: const u8[:]) {
    g_test_stage = stage;
    g_srv_done = false;
    g_cli_done = false;
    g_srv_ok = false;
    g_cli_ok = false;

    assert(seagull_tcp::tcp_arm_accept(g_listen_fd, false, false) == 0);

    let cslot = seagull::task_alloc(0);
    ensure_slot_entry(cslot);
    let cf = cli_frames.take(client_handler { cslot, g_port, stage });
    let prev = replace(slot_table[cslot].cli, cf);
    if prev { cli_frames.release(prev); }
    slot_table[cslot].kind = KIND_CLIENT;
    seagull::task_wake(cslot, seagull::Event.Started);

    let deadline = seagull::now_ns() + 10_000_000_000;
    while !(g_srv_done && g_cli_done) {
        let _ = seagull::reactor_poll_once(true, on_accept, on_step, on_smp);
        assert(seagull::now_ns() < deadline);
    }
    // Pump one non-blocking turn so any queued OP_CLOSE SQEs flush cleanly.
    let _ = seagull::reactor_poll_once(false, on_accept, on_step, on_smp);

    assert(g_srv_ok && g_cli_ok);
    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    print("  [ok] ", label);
}

fn main() {
    print("Running seagull_tcp end-to-end loopback tests...");
    test_varint_sans_io();

    // Pre-encode the 5 VarInts used in Test 2.
    {
        var vb: u8[>..] = [];
        let vals: i32[5] = [0, 300, 2147483647, -1, -2147483648];
        for v in vals { seagull_tcp::encode_varint(v, vb); }
        g_cli_vlen = vb.len;
        for i in vb.len { g_cli_varints[i] = vb[i]; }
    }

    var cfg = seagull::ReactorConfig { .. };
    cfg.sq_entries = 256;
    cfg.rx_count = 64;
    cfg.rx_size = 4096;
    cfg.tx_small_count = 64;
    cfg.tx_small_size = 2048;
    cfg.tx_large_count = 16;
    cfg.tx_large_size = 4096;
    cfg.dma_count = 4;
    cfg.dma_size = 4096;
    cfg.fixed_files_cap = 64;
    cfg.enable_latency_ring = false;
    cfg.enable_poll_ring = false;

    assert(seagull::reactor_init(cfg));

    // Create 16 KiB temp file for zero-copy splice test.
    let tmp_path = "/tmp/seagull_tcp_splice_test.bin";
    {
        var fdata: u8[>..] = [];
        for i in SPLICE_SIZE {
            fdata.push(((i * 73 + 19) & 0xFF) as u8);
        }
        assert(write_file(tmp_path, fdata[..]));
    }
    g_splice_fd = seagull::file_open_raw(tmp_path, seagull::OPEN_READ, 0);
    assert(g_splice_fd >= 0);

    g_listen_fd = seagull_tcp::tcp_listen(seagull::addr_loopback_v4(0), 128, false, false);
    assert(g_listen_fd >= 0);
    let lp = seagull::sock_local_port(g_listen_fd);
    assert(lp > 0);
    g_port = lp as u16;

    run_stage(1, "TCP echo (send_bytes small + 6000 B chunked + recv_chunk)");
    run_stage(2, "Stream framing (recv_until + recv_exact + recv_varint + split residual)");
    run_stage(3, "Scatter-gather send_iov (2 TX iovecs + MSG_MORE)");
    run_stage(4, "Zero-copy send_file_splice (16 KiB file -> TCP loopback)");

    // Cleanup all frames, sockets, temp file, and reactor.
    for i in slot_table.len {
        release_slot_frame(i as u32);
    }
    seagull::close_sync(g_listen_fd);
    seagull::close_sync(g_splice_fd);
    let _ = seagull::file_unlink_raw(tmp_path);
    seagull::reactor_shutdown();

    print("ALL TCP TESTS PASSED");
}
