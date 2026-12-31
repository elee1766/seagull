// End-to-end single-shard io_uring reactor test:
// 1. sleep_ms(15) via real io_uring ext_arg sleep + hierarchical TimerWheel
// 2. Gate + Semaphore cooperative backpressure across 2 concurrent coroutines
// 3. SchedGroup(Latency.Matters { budget_us: 250 }) + yield_now() + latency_ring + zero leaks
import std;
import seagull from "..";

fn noop_accept(fd: i32, more: bool) {
    let _ = fd;
    let _ = more;
}

fn noop_smp() {}

fn compact_cfg() -> seagull::ReactorConfig {
    return seagull::ReactorConfig {
        sq_entries:          64,
        rx_count:            16,
        rx_size:             1024,
        tx_small_count:      16,
        tx_small_size:       1024,
        tx_large_count:      4,
        tx_large_size:       4096,
        dma_count:           4,
        dma_size:            4096,
        fixed_files_cap:     32,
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
}

// ---- Test 1: sleep_ms(15) via io_uring ext_arg + TimerWheel ----
coro fn sleep_worker(ms: u32) -> bool resume seagull::Event {
    return seagull::sleep_ms(ms);
}

var t1_slot: u32 = 0;
var t1_frame: sleep_worker = sleep_worker { 0 };
var t1_done: bool = false;
var t1_ok: bool = false;

fn step_t1(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    assert(slot == t1_slot);
    let w, more = resume(t1_frame, ev);
    if !more {
        t1_ok = result(t1_frame);
        t1_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn test_sleep_timer_wheel() {
    assert(seagull::reactor_init(compact_cfg()));

    t1_done = false;
    t1_ok = false;
    t1_frame = sleep_worker { 15 };
    t1_slot = seagull::task_alloc(0);
    let t0 = seagull::now_ns();
    seagull::task_wake(t1_slot, seagull::Event.Started);

    while !t1_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_t1, noop_smp);
        assert(seagull::now_ns() - t0 < 5_000_000_000);
    }

    let elapsed_ns = seagull::now_ns() - t0;
    assert(t1_ok);
    assert(elapsed_ns >= 12_000_000); // >= 12 ms monotonic elapsed
    assert(seagull::shard_metrics.uring_enters >= 1);
    assert(seagull::timer_active_count() == 0);

    seagull::reactor_shutdown();
    assert(seagull::reactor.ring == 0);
    print("  [ok] test 1: sleep_ms(15) elapsed=", elapsed_ns / 1_000_000, "ms uring_enters=", seagull::shard_metrics.uring_enters);
}

// ---- Test 2: Gate + Semaphore cooperative backpressure (2 concurrent coroutines) ----
coro fn holder_worker(gid: u32, sid: u32) -> bool resume seagull::Event {
    if !seagull::gate_enter(gid) {
        return false;
    }
    if !seagull::sem_acquire(sid, 1, 1000) {
        seagull::reactor_gate_leave(gid);
        return false;
    }
    if !seagull::sleep_ms(10) {
        seagull::reactor_sem_release(sid, 1);
        seagull::reactor_gate_leave(gid);
        return false;
    }
    // Release semaphore first, yield so waiter acquires sem and enters gate_close,
    // then leave the gate to wake the closer cleanly.
    seagull::reactor_sem_release(sid, 1);
    if !seagull::yield_now() {
        seagull::reactor_gate_leave(gid);
        return false;
    }
    seagull::reactor_gate_leave(gid);
    return true;
}

coro fn waiter_worker(gid: u32, sid: u32) -> bool resume seagull::Event {
    if !seagull::sem_acquire(sid, 1, 2000) {
        return false;
    }
    seagull::reactor_sem_release(sid, 1);
    return seagull::gate_close(gid);
}

var t2_holder_slot: u32 = 0;
var t2_waiter_slot: u32 = 0;
var t2_holder: holder_worker = holder_worker { 0, 0 };
var t2_waiter: waiter_worker = waiter_worker { 0, 0 };
var t2_holder_done: bool = false;
var t2_holder_ok: bool = false;
var t2_waiter_done: bool = false;
var t2_waiter_ok: bool = false;
var t2_waiter_suspended_sem: bool = false;
var t2_waiter_suspended_gate: bool = false;

fn step_t2(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    if slot == t2_holder_slot {
        let w, more = resume(t2_holder, ev);
        if !more {
            t2_holder_ok = result(t2_holder);
            t2_holder_done = true;
            return seagull::Wait.Yield, false;
        }
        return w, true;
    }
    assert(slot == t2_waiter_slot);
    let w, more = resume(t2_waiter, ev);
    if !more {
        t2_waiter_ok = result(t2_waiter);
        t2_waiter_done = true;
        return seagull::Wait.Yield, false;
    }
    match w {
        WaitSem  => { t2_waiter_suspended_sem = true; },
        WaitGate => { t2_waiter_suspended_gate = true; },
        _        => {},
    }
    return w, true;
}

fn test_gate_and_semaphore() {
    assert(seagull::reactor_init(compact_cfg()));

    let gid = seagull::gate_create();
    let sid = seagull::sem_create(1);

    t2_holder_done = false;
    t2_holder_ok = false;
    t2_waiter_done = false;
    t2_waiter_ok = false;
    t2_waiter_suspended_sem = false;
    t2_waiter_suspended_gate = false;

    t2_holder = holder_worker { gid, sid };
    t2_waiter = waiter_worker { gid, sid };
    t2_holder_slot = seagull::task_alloc(0);
    t2_waiter_slot = seagull::task_alloc(0);

    let t0 = seagull::now_ns();
    seagull::task_wake(t2_holder_slot, seagull::Event.Started);
    seagull::task_wake(t2_waiter_slot, seagull::Event.Started);

    while !t2_holder_done || !t2_waiter_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_t2, noop_smp);
        assert(seagull::now_ns() - t0 < 5_000_000_000);
    }

    let elapsed_ns = seagull::now_ns() - t0;
    assert(t2_holder_ok);
    assert(t2_waiter_ok);
    assert(t2_waiter_suspended_sem);
    assert(t2_waiter_suspended_gate);
    assert(elapsed_ns >= 8_000_000);
    assert(seagull::gate_is_closed(gid));
    assert(seagull::gate_active(gid) == 0);
    assert(!seagull::gate_enter(gid));
    assert(seagull::sem_available(sid) == 1);
    assert(seagull::timer_active_count() == 0);

    seagull::reactor_shutdown();
    assert(seagull::reactor.ring == 0);
    print("  [ok] test 2: Gate + Semaphore backpressure elapsed=", elapsed_ns / 1_000_000, "ms");
}

// ---- Test 3: SchedGroup(Latency.Matters { budget_us: 250 }) + yield_now() + latency_ring + zero leaks ----
coro fn latency_yield_worker(iters: u32) -> u32 resume seagull::Event {
    var count: u32 = 0;
    for i in iters {
        if !seagull::yield_now() {
            return count;
        }
        count += 1;
    }
    if !seagull::sleep_ms(5) {
        return count;
    }
    return count;
}

var t3_slot: u32 = 0;
var t3_frame: latency_yield_worker = latency_yield_worker { 0 };
var t3_done: bool = false;
var t3_yields: u32 = 0;

fn step_t3(slot: u32, ev: seagull::Event) -> seagull::Wait, bool {
    assert(slot == t3_slot);
    let w, more = resume(t3_frame, ev);
    if !more {
        t3_yields = result(t3_frame);
        t3_done = true;
        return seagull::Wait.Yield, false;
    }
    return w, true;
}

fn test_latency_sched_group_and_zero_leaks() {
    assert(seagull::reactor_init(compact_cfg()));

    let lat_gid = seagull::sched_create_group(1000, seagull::Latency.Matters { budget_us: 250 });
    assert(lat_gid != 255);
    assert(seagull::sched_group_uses_latency_ring(lat_gid));
    assert(seagull::target_ring_for_group(lat_gid) == seagull::RING_LATENCY);

    t3_done = false;
    t3_yields = 0;
    t3_frame = latency_yield_worker { 6 };
    t3_slot = seagull::task_alloc(lat_gid);

    let t0 = seagull::now_ns();
    seagull::task_wake(t3_slot, seagull::Event.Started);
    assert(seagull::sched_effective_quota_ns() == 250_000);

    var saw_latency_poll_armed = false;
    while !t3_done {
        let _ = seagull::reactor_poll_once(true, noop_accept, step_t3, noop_smp);
        if seagull::reactor.latency_poll_armed {
            saw_latency_poll_armed = true;
        }
        assert(seagull::now_ns() - t0 < 5_000_000_000);
    }

    assert(t3_yields == 6);
    assert(saw_latency_poll_armed);
    assert(seagull::sched_group_run_ns(lat_gid) > 0);
    assert(!seagull::sched_has_ready());
    assert(seagull::timer_active_count() == 0);

    // Verify zero-copy Goose-owned TX & DMA slices align with C ring views.
    let ring = seagull::reactor.ring;
    assert(ring != 0);
    let tx_raw = seagull::tx_alloc(ring, false);
    assert(tx_raw >= 0);
    let tx_id = tx_raw as u16;
    let tx_s = seagull::tx_slice(tx_id);
    assert(tx_s.len == 1024);
    tx_s[0] = 0xAB;
    tx_s[1] = 0xCD;
    seagull::tx_free(ring, tx_id);

    let dma_raw = seagull::dma_alloc(ring);
    assert(dma_raw >= 0);
    let dma_id = dma_raw as u16;
    let dma_s = seagull::dma_slice(dma_id);
    assert(dma_s.len == 4096);
    dma_s[0] = 0x42;
    var dma_chk: u8[1] = [0];
    assert(seagull::dma_read(ring, dma_id, 0, dma_chk[..]) == 1 && dma_chk[0] == 0x42);
    seagull::dma_free(ring, dma_id);

    // Verify zero leaks across ring slabs and flat tables prior to shutdown.
    assert(seagull::tx_small_in_use(ring) == 0);
    assert(seagull::tx_large_in_use(ring) == 0);
    assert(seagull::dma_in_use(ring) == 0);
    assert(seagull::conn_active_count() == 0);
    assert(seagull::rx_queue_active_count() == 0);

    seagull::reactor_shutdown();
    assert(seagull::reactor.ring == 0);
    assert(seagull::timer_active_count() == 0);
    assert(seagull::conn_active_count() == 0);
    print("  [ok] test 3: Latency.Matters(250us) yields=", t3_yields, " latency_poll_armed=true zero_copy_arenas=ok zero_leaks=ok");
}

fn main() {
    print("Running seagull single-shard io_uring reactor tests...");
    test_sleep_timer_wheel();
    test_gate_and_semaphore();
    test_latency_sched_group_and_zero_leaks();
    print("ALL REACTOR TESTS PASSED");
}
