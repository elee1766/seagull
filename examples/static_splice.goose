// Zero-copy HTTP static file streamer demonstrating seagull_tcp's
// recv_until("\r\n\r\n") + send_iov (MSG_MORE) + send_file_splice pipeline.
//
// Usage:
//   ./static_splice                         (default: 32 KiB loopback self-test)
//   ./static_splice --self-test             (explicit loopback self-test)
//   ./static_splice --listen PORT FILE_PATH (serve FILE_PATH on 0.0.0.0:PORT)
import std;
import os;
import slot_pool;
import seagull from "..";
import seagull.tcp;

const IO_TIMEOUT_MS:   u32 = 10000;
const SELF_TEST_BYTES: i64 = 32768;

// ---- Shard-local state ----
var g_listen_fd:  i32 = -1;
var g_file_fd:    i32 = -1;
var g_file_size:  u64 = 0;
var g_self_test:  bool = true;
var g_cli_done:   bool = false;
var g_cli_ok:     bool = false;

var g_req_buf:    u8[4096]  = [0; 4096];
var g_resp_hdr:   u8[1024]  = [0; 1024];
var g_resp_body:  u8[32768] = [0; 32768];
var g_hdr_part2:  u8[128]   = [0; 128];
var g_hdr_part2_len: u32    = 0;

// Builds "Content-Length: <n>\r\nConnection: close\r\n\r\n" into g_hdr_part2.
fn format_content_length_header(n: u64) {
    var out: u8[>..] = [];
    format(out, "Content-Length: ", n, "\r\nConnection: close\r\n\r\n");
    g_hdr_part2_len = out.len as u32;
    for i in out.len {
        g_hdr_part2[i] = out[i];
    }
}

// Server connection handler:
//  1. Reads HTTP request headers via `recv_until("\r\n\r\n")`.
//  2. Sends HTTP response headers as 2 scatter-gather iovecs in one SQE with `MSG_MORE`.
//  3. Streams file payload zero-copy via `send_file_splice`.
coro fn static_server_conn(
    c: seagull::Conn&,
) -> bool resume seagull::Event {
    var rf = seagull_tcp::recv_until { c, "\r\n\r\n", g_req_buf[..], 4096, IO_TIMEOUT_MS };
    var rev = seagull::Event.Started;
    loop {
        let w, more = resume(rf, rev);
        if !more { break; }
        rev = yield w;
    }
    let req_len, rok = result(rf);
    if !rok || req_len == 0 {
        return false;
    }

    // Stage 2-vector HTTP response header with MSG_MORE so header + spliced body coalesce.
    let id1 = seagull::tx_alloc(c.ring, false);
    let id2 = seagull::tx_alloc(c.ring, false);
    if id1 < 0 || id2 < 0 {
        if id1 >= 0 { seagull::tx_free(c.ring, id1 as u16); }
        if id2 >= 0 { seagull::tx_free(c.ring, id2 as u16); }
        return false;
    }
    let tx1 = id1 as u16;
    let tx2 = id2 as u16;

    let part1 = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n";
    let w1 = seagull::tx_write(c.ring, tx1, 0, part1);
    let w2 = seagull::tx_write(c.ring, tx2, 0, g_hdr_part2[..g_hdr_part2_len]);
    if w1 != part1.len || w2 < 0 || (w2 as u32) != g_hdr_part2_len {
        seagull::tx_free(c.ring, tx2);
        seagull::tx_free(c.ring, tx1);
        return false;
    }

    let r0 = seagull::tx_iov_reset(c.ring, tx1);
    let p1 = seagull::tx_iov_push(c.ring, tx1, seagull_tcp::IOV_SRC_TX, tx1, 0, part1.len as u32);
    let p2 = seagull::tx_iov_push(c.ring, tx1, seagull_tcp::IOV_SRC_TX, tx2, 0, g_hdr_part2_len);
    if r0 < 0 || p1 < 0 || p2 < 0 {
        seagull::tx_free(c.ring, tx2);
        seagull::tx_free(c.ring, tx1);
        return false;
    }

    let hdr_flags: u8 = if g_file_size > 0 { seagull::SEND_F_MORE } else { 0 };
    var sf = seagull_tcp::send_iov { c, tx1, hdr_flags, IO_TIMEOUT_MS };
    var sev = seagull::Event.Started;
    loop {
        let w, more = resume(sf, sev);
        if !more { break; }
        sev = yield w;
    }
    let sent, sok = result(sf);
    seagull::tx_free(c.ring, tx2);
    seagull::tx_free(c.ring, tx1);
    if !sok || sent == 0 {
        return false;
    }

    // Zero-copy splice the entire file straight into the socket.
    let sp_ok = seagull_tcp::send_file_splice(c, g_file_fd, false, 0, g_file_size, IO_TIMEOUT_MS);
    return sp_ok;
}

// Loopback HTTP client verifying headers + 32 KiB zero-copy spliced body.
coro fn self_test_client(
    slot: u32,
    port: u16,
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

    let cid = seagull::conn_alloc(fd, false, seagull::addr_loopback_v4(port));
    assert(cid != seagull::CONN_NONE);
    let c .= seagull::conns[cid];
    seagull::task_attach_conn(slot, cid);

    let req = "GET /demo.bin HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let wok = seagull_tcp::send_bytes(c, req, 0, IO_TIMEOUT_MS);
    assert(wok);

    var hf = seagull_tcp::recv_until { c, "\r\n\r\n", g_resp_hdr[..], 1024, IO_TIMEOUT_MS };
    var hev = seagull::Event.Started;
    loop {
        let w, more = resume(hf, hev);
        if !more { break; }
        hev = yield w;
    }
    let hlen, hok = result(hf);
    assert(hok && hlen > 15);
    assert(starts_with(g_resp_hdr[..hlen], "HTTP/1.1 200 OK\r\n"));

    let bok = seagull_tcp::recv_exact(c, g_resp_body[..SELF_TEST_BYTES], IO_TIMEOUT_MS);
    assert(bok);
    for i in SELF_TEST_BYTES {
        let want = ((i * 53 + 11) & 0xFF) as u8;
        assert(g_resp_body[i] == want);
    }

    g_cli_ok = true;
    g_cli_done = true;
    seagull::reactor_request_stop();
    return true;
}

const KIND_NONE:   u8 = 0;
const KIND_SERVER: u8 = 1;
const KIND_CLIENT: u8 = 2;

var srv_frames: slot_pool<static_server_conn> = slot_pool<static_server_conn> { .. };
var cli_frames: slot_pool<self_test_client>   = slot_pool<self_test_client>   { .. };

struct SlotEntry {
    kind: u8,
    srv:  linear static_server_conn&<u32 in srv_frames.items>?,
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
        let slot = seagull::task_alloc(0);
        ensure_slot_entry(slot);
        let cid = seagull::conn_alloc(fd, false, seagull::addr_any_v4(0));
        assert(cid != seagull::CONN_NONE);
        let f = srv_frames.take(static_server_conn { seagull::conns[cid] });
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

fn parse_u16(s: const u8[:]) -> u16, bool {
    if s.len == 0 { return 0, false; }
    var v: u32 = 0;
    for ch in s {
        if ch < '0' || ch > '9' { return 0, false; }
        v = v * 10 + (ch - '0');
        if v > 65535 { return 0, false; }
    }
    return v as u16, true;
}

fn main() {
    var listen_port: u16 = 8080;
    var serve_path: u8[>..] = [];
    serve_path.append("/tmp/seagull_static_splice_demo.bin");

    let argc = arg_count();
    var i: i64 = 1;
    while i < argc {
        var a: u8[>..] = [];
        arg(i, a);
        if a[..] == "--listen" {
            g_self_test = false;
            if i + 1 < argc {
                var p: u8[>..] = [];
                arg(i + 1, p);
                let parsed, ok = parse_u16(p[..]);
                if ok {
                    listen_port = parsed;
                    i += 1;
                }
            }
            if i + 1 < argc {
                serve_path.clear();
                arg(i + 1, serve_path);
                i += 1;
            }
        } else if a[..] == "--self-test" {
            g_self_test = true;
        }
        i += 1;
    }

    var sfd: i32 = -1;
    if !g_self_test {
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
    cfg.fixed_files_cap = 128;
    cfg.enable_latency_ring = false;
    cfg.enable_poll_ring = false;
    cfg.signal_fd = sfd;

    assert(seagull::reactor_init(cfg));

    if g_self_test {
        var payload: u8[>..] = [];
        for j in SELF_TEST_BYTES {
            payload.push(((j * 53 + 11) & 0xFF) as u8);
        }
        assert(write_file(serve_path[..], payload[..]));
    }

    g_file_fd = seagull::file_open_raw(serve_path[..], seagull::OPEN_READ, 0);
    assert(g_file_fd >= 0);
    let fsz = seagull::file_size_raw(g_file_fd);
    assert(fsz >= 0);
    g_file_size = fsz as u64;
    format_content_length_header(g_file_size);

    let bind_addr = if g_self_test {
        seagull::addr_loopback_v4(0)
    } else {
        seagull::addr_any_v4(listen_port)
    };
    g_listen_fd = seagull_tcp::tcp_listen(bind_addr, seagull_tcp::DEFAULT_BACKLOG, true, false);
    assert(g_listen_fd >= 0);
    let actual_port = seagull::sock_local_port(g_listen_fd);
    assert(actual_port > 0);
    assert(seagull_tcp::tcp_arm_accept(g_listen_fd, false, true) == 0);

    if g_self_test {
        let cslot = seagull::task_alloc(0);
        ensure_slot_entry(cslot);
        let cf = cli_frames.take(self_test_client { cslot, actual_port as u16 });
        let prev = replace(slot_table[cslot].cli, cf);
        if prev { cli_frames.release(prev); }
        slot_table[cslot].kind = KIND_CLIENT;
        seagull::task_wake(cslot, seagull::Event.Started);
    } else {
        print("seagull static_splice serving ", serve_path[..], " (", g_file_size, " B) on 0.0.0.0:", actual_port);
    }

    while !seagull::reactor_should_stop() {
        let _ = seagull::reactor_poll_once(true, on_accept, on_step, on_smp);
    }
    let _ = seagull::reactor_poll_once(false, on_accept, on_step, on_smp);

    for j in slot_table.len {
        release_slot_frame(j as u32);
        seagull::task_release(j as u32);
    }
    assert(seagull::tx_small_in_use(seagull::reactor.ring) == 0);
    assert(seagull::tx_large_in_use(seagull::reactor.ring) == 0);
    seagull::close_sync(g_listen_fd);
    seagull::close_sync(g_file_fd);
    if sfd >= 0 { seagull::close_sync(sfd); }
    if g_self_test {
        let _ = seagull::file_unlink_raw(serve_path[..]);
    }
    seagull::reactor_shutdown();

    if g_self_test {
        assert(g_cli_done && g_cli_ok);
        print("static_splice self-test passed (", g_file_size, " bytes zero-copy spliced)");
    }
}
