// Tests for seagull_disk:
// 1. Pure-Goose fair_queue dual-cost (IOPS + bandwidth, 3x write weight) & proportional sharing.
// 2. End-to-end io_uring O_DIRECT (+ fallback) DmaFile test on /tmp/seagull_test_disk.bin:
//    - 16 KiB coalesced unaligned writes via DmaWriter + dma_fsync
//    - Exact byte-for-byte readback via DmaReader (unaligned chunks)
//    - Zero-copy Goose to_bytes/from_bytes persistence of a variable-mode enum array
//    - Clean unlink and zero DMA slab leaks.
import std;
import seagull      from "../../seagull";
import seagull_disk from "..";

namespace d = seagull_disk;

// ---- Variable-mode enum array for zero-copy Goose persistence test ----
enum DiskRecord {
    Header { magic: u32, version: u16 },
    Chunk  { cx: i32, cz: i32, payload: u8[] },
    Tag    { name: u8[] },
}

// ---- Test 1: Pure-Goose dual-cost fair_queue scheduler ----
fn test_fair_queue() {
    d::fq_init(d::DiskQueueCfg { .. });

    // 1a. Verify dual-cost formula: base_iops_cost(8) + ceil(bytes / 4096) * (read=1 | write=3).
    assert(d::fq_cost(0, false) == 8);
    assert(d::fq_cost(0, true) == 8);
    assert(d::fq_cost(4096, false) == 9);    // 8 + 1*1
    assert(d::fq_cost(4096, true) == 11);    // 8 + 1*3
    assert(d::fq_cost(65536, false) == 24);  // 8 + 16*1
    assert(d::fq_cost(65536, true) == 56);   // 8 + 16*3
    assert(d::fq_cost(4097, false) == 10);   // 8 + 2*1 (unaligned rounds up)
    assert(d::fq_cost(4097, true) == 14);    // 8 + 2*3

    // Bandwidth component of writes is exactly 3x reads.
    let read_bw_64k  = d::fq_cost(65536, false) - 8;
    let write_bw_64k = d::fq_cost(65536, true) - 8;
    assert(write_bw_64k == 3 * read_bw_64k);

    // 1b. Verify HotRead (shares=1000) beats Compact (shares=100) proportionally (10:1).
    d::fq_init(d::DiskQueueCfg { .. });
    assert(!d::fq_can_dispatch());
    assert(d::fq_pending_count() == 0);
    assert(d::fq_in_flight_ops() == 0);

    // Keep both HotRead and Compact continuously backlogged with equal 4 KiB reads.
    d::fq_enqueue(d::IO_CLASS_HOT_READ, 100, 1, 4096, false);
    d::fq_enqueue(d::IO_CLASS_COMPACT,  200, 2, 4096, false);
    assert(d::fq_pending_count() == 2);
    assert(d::fq_can_dispatch());

    var hot_picks: u32 = 0;
    var cmp_picks: u32 = 0;
    for step in 110 {
        let slot, gen, cost, ok = d::fq_pick();
        assert(ok);
        assert(cost == 9);
        assert(d::fq_in_flight_ops() == 1);
        d::fq_complete(cost);
        assert(d::fq_in_flight_ops() == 0);
        if slot == 100 {
            assert(gen == 1);
            hot_picks += 1;
            d::fq_enqueue(d::IO_CLASS_HOT_READ, 100, 1, 4096, false);
        } else {
            assert(slot == 200 && gen == 2);
            cmp_picks += 1;
            d::fq_enqueue(d::IO_CLASS_COMPACT, 200, 2, 4096, false);
        }
    }
    // 1000 vs 100 shares => 10:1 => ~100 HotRead vs ~10 Compact over 110 picks.
    assert(hot_picks >= 99 && hot_picks <= 101);
    assert(cmp_picks >= 9 && cmp_picks <= 11);
    assert(d::fq_class_dispatched(d::IO_CLASS_HOT_READ) == hot_picks);
    assert(d::fq_class_dispatched(d::IO_CLASS_COMPACT) == cmp_picks);

    // 1c. Verify 3-way shares (HotRead=1000, Flush=300, Compact=100) + write cost penalty.
    // HotRead does 4 KiB reads (cost=9), Flush does 64 KiB writes (cost=56),
    // Compact does 64 KiB writes (cost=56). Flush's 56-cost writes should get ~3x Compact,
    // while HotRead's cheap 9-cost reads at 1000 shares dominate op count heavily.
    d::fq_init(d::DiskQueueCfg { .. });
    d::fq_enqueue(d::IO_CLASS_HOT_READ, 1, 1, 4096,  false);
    d::fq_enqueue(d::IO_CLASS_FLUSH,    2, 2, 65536, true);
    d::fq_enqueue(d::IO_CLASS_COMPACT,  3, 3, 65536, true);

    var h_ops: u32 = 0;
    var f_ops: u32 = 0;
    var c_ops: u32 = 0;
    for step in 200 {
        let slot, _, cost, ok = d::fq_pick();
        assert(ok);
        d::fq_complete(cost);
        if slot == 1 {
            assert(cost == 9);
            h_ops += 1;
            d::fq_enqueue(d::IO_CLASS_HOT_READ, 1, 1, 4096, false);
        } else if slot == 2 {
            assert(cost == 56);
            f_ops += 1;
            d::fq_enqueue(d::IO_CLASS_FLUSH, 2, 2, 65536, true);
        } else {
            assert(slot == 3 && cost == 56);
            c_ops += 1;
            d::fq_enqueue(d::IO_CLASS_COMPACT, 3, 3, 65536, true);
        }
    }
    assert(h_ops > f_ops * 10);
    assert(f_ops >= c_ops * 2);

    // 1d. Verify max_in_flight_ops & max_in_flight_cost throttling + FIFO order.
    d::fq_init(d::DiskQueueCfg {
        max_in_flight_ops:  2,
        max_in_flight_cost: 60,
        base_iops_cost:     8,
        read_page_cost:     1,
        write_page_cost:    3,
    });
    d::fq_enqueue(d::IO_CLASS_HOT_READ, 10, 1, 65536, true);  // cost = 56
    d::fq_enqueue(d::IO_CLASS_HOT_READ, 20, 2, 65536, true);  // cost = 56
    d::fq_enqueue(d::IO_CLASS_HOT_READ, 30, 3, 4096,  false); // cost = 9
    assert(d::fq_pending_count() == 3);

    // Pick 1: slot 10 (cost 56 < 60), still room for 1 more op before crossing cost cap.
    let s1, g1, c1, ok1 = d::fq_pick();
    assert(ok1 && s1 == 10 && g1 == 1 && c1 == 56);
    assert(d::fq_in_flight_ops() == 1);
    assert(d::fq_in_flight_cost() == 56);
    assert(d::fq_can_dispatch());

    // Pick 2: slot 20 (cost 56), now in_flight_ops == 2 and in_flight_cost == 112 >= 60 -> blocked!
    let s2, g2, c2, ok2 = d::fq_pick();
    assert(ok2 && s2 == 20 && g2 == 2 && c2 == 56);
    assert(!d::fq_can_dispatch());
    let _, _, _, ok_blocked = d::fq_pick();
    assert(!ok_blocked);

    // Complete slot 10 -> in_flight_ops == 1, in_flight_cost == 56 < 60 -> unblocked!
    d::fq_complete(c1);
    assert(d::fq_can_dispatch());
    let s3, g3, c3, ok3 = d::fq_pick();
    assert(ok3 && s3 == 30 && g3 == 3 && c3 == 9);
    assert(d::fq_pending_count() == 0);
    d::fq_complete(c2);
    d::fq_complete(c3);
    assert(d::fq_in_flight_ops() == 0);
    assert(d::fq_in_flight_cost() == 0);

    // 1e. Verify idle-class vtime clamping (waking Compact cannot starve HotRead).
    d::fq_init(d::DiskQueueCfg { .. });
    for i in 30 {
        d::fq_enqueue(d::IO_CLASS_HOT_READ, i as u32, 1, 4096, false);
        let _, _, cost, ok = d::fq_pick();
        assert(ok);
        d::fq_complete(cost);
    }
    let hot_vt = d::fq_class_vtime(d::IO_CLASS_HOT_READ);
    assert(hot_vt > 0);
    // Compact slept the whole time; enqueueing now clamps its vtime up to hot_vt.
    d::fq_enqueue(d::IO_CLASS_COMPACT, 999, 1, 4096, false);
    assert(d::fq_class_vtime(d::IO_CLASS_COMPACT) >= hot_vt);

    // Alignment helpers sanity check.
    assert(d::dma_align_up(0) == 0);
    assert(d::dma_align_up(1) == 4096);
    assert(d::dma_align_up(4096) == 4096);
    assert(d::dma_align_up(4097) == 8192);
    assert(d::dma_is_aligned(0) && d::dma_is_aligned(16384) && !d::dma_is_aligned(4097));

    print("  [ok] test 1: fair_queue dual-cost (3x write), 10:1 shares, throttling, idle clamp");
}

// ---- Test 2: End-to-end io_uring O_DIRECT DmaFile + DmaWriter + DmaReader + to_bytes/from_bytes ----

fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

var g_expected:   u8[16384] = [0; 16384];
var g_read_back:  u8[16384] = [0; 16384];
var g_read_chunk: u8[1000]  = [0; 1000];
var g_wire_in:    u8[>..]   = [];
var g_wire_out:   u8[>..]   = [];

var g_fd:     i32  = -1;
var g_fixed:  bool = false;
var g_dma_id: u16  = 0;
var g_writer: d::DmaWriter = d::DmaWriter { fd: -1, fixed: false, file_offset: 0, buf_pos: 0, io_class: d::IO_CLASS_FLUSH };
var g_reader: d::DmaReader = d::DmaReader { fd: -1, fixed: false, file_offset: 0, file_len: 0, buf_pos: 0, buf_len: 0, io_class: d::IO_CLASS_HOT_READ };

// Phase A coroutine: write 16 KiB via DmaWriter in unaligned chunks + flush + dma_fsync,
// then persist variable-mode enum array via dma_write_bytes + dma_fsync at offset 16384.
coro fn write_phase_coro() -> bool resume seagull::Event {
    // 3000 + 5000 + 4096 + 4288 = 16384 bytes (crosses 8 KiB DMA buffer multiple times)
    if !d::dma_writer_write(g_writer, g_dma_id, g_expected[0..3000])     { return false; }
    if !d::dma_writer_write(g_writer, g_dma_id, g_expected[3000..8000])  { return false; }
    if !d::dma_writer_write(g_writer, g_dma_id, g_expected[8000..12096]) { return false; }
    if !d::dma_writer_write(g_writer, g_dma_id, g_expected[12096..16384]) { return false; }
    if !d::dma_writer_flush(g_writer, g_dma_id, true) { return false; }
    if !d::dma_fsync(g_fd, g_fixed, true, d::IO_CLASS_FLUSH) { return false; }

    // Zero-copy Goose persistence at 4 KiB-aligned offset 16384
    if !d::dma_write_bytes(g_fd, g_fixed, 16384, g_wire_in[..]) { return false; }
    if !d::dma_fsync(g_fd, g_fixed, true, d::IO_CLASS_FLUSH) { return false; }
    return true;
}

var wp_slot: u32 = 0;
var wp_frame: write_phase_coro = write_phase_coro {};
var wp_done: bool = false;
var wp_ok: bool = false;

fn step_write_phase(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    assert(slot == wp_slot);
    let w, more = resume(wp_frame, ev);
    if !more {
        wp_ok = result(wp_frame);
        wp_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

// Phase B: drive public 2-result `dma_reader_read` directly in unaligned 1000-byte chunks.
var rd_slot: u32 = 0;
var rd_frame: d::dma_reader_read = d::dma_reader_read { g_reader, 0, g_read_chunk[..] };
var rd_done: bool = false;
var rd_got: u32 = 0;
var rd_ok: bool = false;

fn step_read_chunk(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    assert(slot == rd_slot);
    let w, more = resume(rd_frame, ev);
    if !more {
        let got, ok = result(rd_frame);
        rd_got = got;
        rd_ok = ok;
        rd_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

// Phase C: read back persisted Goose bytes via dma_read_bytes directly as a frame.
var rb_slot: u32 = 0;
var rb_frame: d::dma_read_bytes = d::dma_read_bytes { -1, false, 0, g_wire_out };
var rb_done: bool = false;
var rb_ok: bool = false;

fn step_read_bytes(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    assert(slot == rb_slot);
    let w, more = resume(rb_frame, ev);
    if !more {
        rb_ok = result(rb_frame);
        rb_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn test_dma_e2e() {
    let cfg = seagull::ReactorConfig {
        sq_entries:          64,
        rx_count:            16,
        rx_size:             4096,
        tx_small_count:      16,
        tx_small_size:       4096,
        tx_large_count:      4,
        tx_large_size:       4096,
        dma_count:           16,
        dma_size:            12288, // 12 KiB DMA blocks: 16 KiB exercises auto-flush + tail-flush
        fixed_files_cap:     64,
        enable_latency_ring: true,
        enable_poll_ring:    false,
        task_quota_us:       500,
        policy:              seagull::PollPolicy.Sleep,
        shard_id:            0,
        num_shards:          1,
        smp_mesh:            0,
        stall_detector:      0,
        signal_fd:           -1,
    };
    assert(seagull::reactor_init(cfg));

    // Populate deterministic 16 KiB stream test pattern.
    for i in 16384 {
        g_expected[i] = ((i * 37 + 13) & 0xFF) as u8;
        g_read_back[i] = 0;
    }

    // Build variable-mode enum array and serialize via Goose `to_bytes`.
    var recs: DiskRecord..[>..] = [];
    recs.push(DiskRecord.Header { magic: 0x53474442, version: 1 });
    recs.push(DiskRecord.Chunk { cx: -3, cz: 7, payload: "chunk-alpha-blocks" });
    recs.push(DiskRecord.Chunk { cx: 12, cz: -4, payload: "chunk-beta-entities-xyz" });
    recs.push(DiskRecord.Tag { name: "overworld-region-0-0" });
    let wire: u8[>..] = to_bytes(recs);
    g_wire_in.append(wire[..]);

    let path = "/tmp/seagull_test_disk.bin";
    let fd, fixed = d::dma_open(path, true, true, true, true);
    assert(fd >= 0);
    assert(fixed);
    g_fd = fd;
    g_fixed = fixed;

    let dma_raw = seagull::dma_alloc(seagull::reactor.ring);
    assert(dma_raw >= 0);
    g_dma_id = dma_raw as u16;
    assert(seagull::dma_in_use(seagull::reactor.ring) == 1);

    // Phase A: DmaWriter 16 KiB + dma_fsync + dma_write_bytes
    g_writer = d::dma_writer_init(g_fd, g_fixed, d::IO_CLASS_FLUSH);
    wp_done = false;
    wp_ok = false;
    wp_frame = write_phase_coro {};
    wp_slot = seagull::task_alloc(0);
    seagull::task_wake(wp_slot, seagull::Event.Started);

    let t0 = seagull::now_ns();
    while !wp_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_write_phase, noop_smp);
        assert(seagull::now_ns() - t0 < 5_000_000_000);
    }
    assert(wp_ok);
    assert(d::dma_file_size(g_fd, g_fixed) >= 20480); // 16384 stream + >=4096 aligned record block

    // Phase B: DmaReader 16 KiB readback in 1000-byte unaligned slices
    g_reader = d::DmaReader {
        fd:          g_fd,
        fixed:       g_fixed,
        file_offset: 0,
        file_len:    16384,
        buf_pos:     0,
        buf_len:     0,
        io_class:    d::IO_CLASS_HOT_READ,
    };

    var got_total: i64 = 0;
    while got_total < 16384 {
        rd_done = false;
        rd_got = 0;
        rd_ok = false;
        rd_frame = d::dma_reader_read { g_reader, g_dma_id, g_read_chunk[..] };
        rd_slot = seagull::task_alloc(0);
        seagull::task_wake(rd_slot, seagull::Event.Started);

        let tr = seagull::now_ns();
        while !rd_done {
            let _ = seagull::reactor_poll_once(true, noop_accept, step_read_chunk, noop_smp);
            assert(seagull::now_ns() - tr < 5_000_000_000);
        }
        assert(rd_ok);
        assert(rd_got > 0);
        for i in rd_got {
            g_read_back[got_total + i] = g_read_chunk[i];
        }
        got_total += rd_got;
    }
    assert(got_total == 16384);

    // One more read must hit clean EOF (0 bytes, ok=true).
    rd_done = false;
    rd_got = 99;
    rd_ok = false;
    rd_frame = d::dma_reader_read { g_reader, g_dma_id, g_read_chunk[..] };
    rd_slot = seagull::task_alloc(0);
    seagull::task_wake(rd_slot, seagull::Event.Started);
    while !rd_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_read_chunk, noop_smp);
    }
    assert(rd_ok && rd_got == 0);

    // Verify exact byte-for-byte match across all 16 KiB!
    for i in 16384 {
        assert(g_read_back[i] == g_expected[i]);
    }

    // Phase C: Read back Goose variable-mode enum array via dma_read_bytes + from_bytes
    rb_done = false;
    rb_ok = false;
    rb_frame = d::dma_read_bytes { g_fd, g_fixed, 16384, g_wire_out };
    rb_slot = seagull::task_alloc(0);
    seagull::task_wake(rb_slot, seagull::Event.Started);
    let tb = seagull::now_ns();
    while !rb_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_read_bytes, noop_smp);
        assert(seagull::now_ns() - tb < 5_000_000_000);
    }
    assert(rb_ok);
    assert(g_wire_out.len == g_wire_in.len);

    let decoded, dok = from_bytes<DiskRecord..[>..]>(g_wire_out[..]);
    assert(dok);
    assert(decoded.len == 4);

    var ridx: i64 = 0;
    for rec in decoded {
        match rec {
            Header &h => {
                assert(ridx == 0 && h.magic == 0x53474442 && h.version == 1);
            },
            Chunk &c => {
                if ridx == 1 {
                    assert(c.cx == -3 && c.cz == 7 && c.payload[..] == "chunk-alpha-blocks");
                } else {
                    assert(ridx == 2 && c.cx == 12 && c.cz == -4 && c.payload[..] == "chunk-beta-entities-xyz");
                }
            },
            Tag &t => {
                assert(ridx == 3 && t.name[..] == "overworld-region-0-0");
            },
        }
        ridx += 1;
    }
    assert(ridx == 4);

    // Cleanup DMA buffer, fixed file, temp file, and reactor.
    seagull::dma_free(seagull::reactor.ring, g_dma_id);
    assert(seagull::dma_in_use(seagull::reactor.ring) == 0);
    d::dma_close(g_fd, g_fixed);
    assert(seagull::file_unlink_raw(path) == 0);
    seagull::reactor_shutdown();
    assert(seagull::reactor.ring == 0);

    print("  [ok] test 2: O_DIRECT 16 KiB DmaWriter/DmaReader + to_bytes/from_bytes round-trip");
}

fn main() {
    print("Running seagull_disk tests...");
    test_fair_queue();
    test_dma_e2e();
    print("ALL DISK TESTS PASSED");
}
