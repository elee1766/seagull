// Async O_DIRECT 4 KiB / 64 KiB read/write throughput benchmark on seagull + seagull_disk.
// Uses io_uring fixed files, 4 KiB-aligned DMA slabs, latency_ring hot reads,
// and fair_queue dual-cost accounting across concurrent pipelined workers.
import std;
import seagull      from "../packages/seagull";
import seagull_disk from "../packages/seagull_disk";

namespace d = seagull_disk;

const BENCH_TOTAL_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per pass
const BENCH_WORKERS:     i64 = 8;               // 8 concurrent in-flight DMA workers

fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

struct BenchSpec {
    fd:         i32  = -1,
    fixed:      bool = false,
    block_size: u32  = 4096,
    is_write:   bool = true,
    ops_each:   u32  = 0,
    io_class:   u8   = d::IO_CLASS_FLUSH,
}

var g_spec: BenchSpec = BenchSpec { .. };

coro fn bench_worker(worker_id: u32, dma_id: u16) -> bool resume seagull::Event {
    let bs = g_spec.block_size;
    let stride = (BENCH_WORKERS as u64) * bs;
    var off: u64 = (worker_id as u64) * bs;

    for op in g_spec.ops_each {
        let _ = op;
        if g_spec.is_write {
            let n = d::dma_write_op(g_spec.fd, g_spec.fixed, dma_id, off, bs, g_spec.io_class);
            if n != bs { return false; }
        } else {
            let n = d::dma_read_op(g_spec.fd, g_spec.fixed, dma_id, off, bs, g_spec.io_class);
            if n != bs { return false; }
        }
        off += stride;
    }
    return true;
}

var w_frames: bench_worker[8] = [
    bench_worker { 0, 0 }, bench_worker { 1, 0 }, bench_worker { 2, 0 }, bench_worker { 3, 0 },
    bench_worker { 4, 0 }, bench_worker { 5, 0 }, bench_worker { 6, 0 }, bench_worker { 7, 0 },
];
var w_slots: u32[8] = [0; 8];
var w_done:  u32    = 0;
var w_fail:  bool   = false;

fn step_bench(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    var idx: i64 = -1;
    for i in BENCH_WORKERS {
        if w_slots[i] == slot {
            idx = i;
            break;
        }
    }
    if idx < 0 {
        return seagull::Wait.Yield, false;
    }
    let w, more = resume(w_frames[idx], ev);
    if !more {
        if !result(w_frames[idx]) {
            w_fail = true;
        }
        w_slots[idx] = 0xFFFFFFFF;
        w_done += 1;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

var sync_slot:  u32 = 0;
var sync_frame: d::dma_fsync = d::dma_fsync { -1, false, true, d::IO_CLASS_FLUSH };
var sync_done:  bool = false;
var sync_ok:    bool = false;

fn step_sync(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    assert(slot == sync_slot);
    let w, more = resume(sync_frame, ev);
    if !more {
        sync_ok = result(sync_frame);
        sync_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn run_pass(label: const u8[:], fd: i32, fixed: bool, block_size: u32, is_write: bool,
            dma_ids: const u16[:]) {
    let total_ops = (BENCH_TOTAL_BYTES / block_size) as u32;
    let ops_each = total_ops / (BENCH_WORKERS as u32);
    let actual_ops = ops_each * (BENCH_WORKERS as u32);
    let actual_bytes = (actual_ops as u64) * block_size;
    let io_class = if is_write { d::IO_CLASS_FLUSH } else { d::IO_CLASS_HOT_READ };
    let op_cost = d::fq_cost(block_size, is_write);

    g_spec = BenchSpec {
        fd:         fd,
        fixed:      fixed,
        block_size: block_size,
        is_write:   is_write,
        ops_each:   ops_each,
        io_class:   io_class,
    };

    w_done = 0;
    w_fail = false;
    let t0 = seagull::now_ns();
    for i in BENCH_WORKERS {
        w_frames[i] = bench_worker { i as u32, dma_ids[i] };
        let s = seagull::task_alloc(0);
        w_slots[i] = s;
        seagull::task_wake(s, seagull::Event.Started);
    }

    while w_done < (BENCH_WORKERS as u32) {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_bench, noop_smp);
    }
    assert(!w_fail);

    if is_write {
        sync_done = false;
        sync_ok = false;
        sync_frame = d::dma_fsync { fd, fixed, true, d::IO_CLASS_FLUSH };
        sync_slot = seagull::task_alloc(0);
        seagull::task_wake(sync_slot, seagull::Event.Started);
        while !sync_done {
            let _ = seagull::reactor_poll_once(true, noop_accept, step_sync, noop_smp);
        }
        assert(sync_ok);
    }

    let elapsed_ns = seagull::now_ns() - t0;
    let safe_ns: u64 = if elapsed_ns == 0 { 1 } else { elapsed_ns };
    let iops = ((actual_ops as u64) * 1_000_000_000) / safe_ns;
    let mb_s = (actual_bytes * 1000) / safe_ns; // MB/s (10^6 bytes/s)
    let elapsed_us = safe_ns / 1000;

    print(
        label,
        ": block=", block_size, "B",
        " ops=", actual_ops,
        " time=", elapsed_us, "us",
        " iops=", iops,
        " throughput=", mb_s, "MB/s",
        " fq_cost/op=", op_cost,
    );
}

fn main() {
    let cfg = seagull::ReactorConfig {
        sq_entries:          256,
        rx_count:            16,
        rx_size:             4096,
        tx_small_count:      16,
        tx_small_size:       4096,
        tx_large_count:      4,
        tx_large_size:       4096,
        dma_count:           16,
        dma_size:            65536, // 64 KiB page-aligned DMA slab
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
    d::fq_init(d::DiskQueueCfg { .. });

    let path = "/tmp/seagull_disk_bench.bin";
    let fd, fixed = d::dma_open(path, true, true, true, true);
    assert(fd >= 0);

    // Allocate 8 64 KiB DMA buffers and fill with deterministic test pattern.
    var dma_ids: u16[8] = [0; 8];
    var pattern: u8[4096] = [0; 4096];
    for i in 4096 {
        pattern[i] = ((i * 29 + 7) & 0xFF) as u8;
    }
    for i in BENCH_WORKERS {
        let raw_id = seagull::dma_alloc(seagull::reactor.ring);
        assert(raw_id >= 0);
        dma_ids[i] = raw_id as u16;
        for blk in 16 {
            let rc = seagull::dma_write(seagull::reactor.ring, dma_ids[i], (blk as u32) * 4096, pattern[..]);
            assert(rc == 4096);
        }
    }

    print("Seagull O_DIRECT Disk Benchmark (total=", BENCH_TOTAL_BYTES / 1024, "KiB, depth=", BENCH_WORKERS, ", fixed=", fixed, ")");
    run_pass("  4KiB write+fsync", fd, fixed, 4096,  true,  dma_ids[..]);
    run_pass("  4KiB read       ", fd, fixed, 4096,  false, dma_ids[..]);
    run_pass(" 64KiB write+fsync", fd, fixed, 65536, true,  dma_ids[..]);
    run_pass(" 64KiB read       ", fd, fixed, 65536, false, dma_ids[..]);

    for i in BENCH_WORKERS {
        seagull::dma_free(seagull::reactor.ring, dma_ids[i]);
    }
    assert(seagull::dma_in_use(seagull::reactor.ring) == 0);
    d::dma_close(fd, fixed);
    let _ = seagull::file_unlink_raw(path);
    seagull::reactor_shutdown();
}
