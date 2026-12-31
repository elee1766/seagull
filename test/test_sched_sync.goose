// Unit tests for seagull.sched (CFS groups, Latency budgets, preemption, watermarks)
// and seagull.sync (Gate, Semaphore, Chan, plus coroutine Wait/Event integration).
import std;
import seagull from "..";
import seagull.sched;
import seagull.sync;

fn test_cfs_proportional_sharing() {
    seagull::sched_init(2000); // 2 ms default quota

    let g_hi = seagull::sched_create_group(1000, seagull::Latency.NotImportant);
    let g_lo = seagull::sched_create_group(250, seagull::Latency.NotImportant);
    assert(g_hi == 1);
    assert(g_lo == 2);
    assert(!seagull::sched_group_uses_latency_ring(g_hi));
    assert(!seagull::sched_group_uses_latency_ring(g_lo));

    // Enqueue one continuously-runnable task in each group and simulate 100 slices of 100 us.
    seagull::sched_enqueue(g_hi, 101);
    seagull::sched_enqueue(g_lo, 202);
    assert(seagull::sched_has_ready());

    var hi_picks: u32 = 0;
    var lo_picks: u32 = 0;
    for step in 100 {
        let slot, gid, ok = seagull::sched_pick();
        assert(ok);
        if gid == g_hi {
            assert(slot == 101);
            hi_picks += 1;
        } else {
            assert(gid == g_lo);
            assert(slot == 202);
            lo_picks += 1;
        }
        seagull::sched_charge(gid, 100000); // 100 us
        seagull::sched_enqueue(gid, slot);
    }

    // 1000 vs 250 shares => 4:1 ratio => 80 vs 20 picks (within +/- 1 slice).
    assert(hi_picks >= 79 && hi_picks <= 81);
    assert(lo_picks >= 19 && lo_picks <= 21);
    assert(seagull::sched_group_run_ns(g_hi) == (hi_picks as u64) * 100000);
    assert(seagull::sched_group_run_ns(g_lo) == (lo_picks as u64) * 100000);

    // Idle group wake clamping: a group that slept while others reached high vruntime
    // should be clamped to >= min_vruntime - default_quota_ns (not 0).
    let g_idle = seagull::sched_create_group(1000, seagull::Latency.NotImportant);
    // Advance hi & lo further while g_idle sleeps.
    for step in 20 {
        let slot, gid, ok = seagull::sched_pick();
        assert(ok);
        seagull::sched_charge(gid, 500000);
        seagull::sched_enqueue(gid, slot);
    }
    let vr_hi = seagull::sched_group_vruntime(g_hi);
    // Force g_idle's vruntime back to 0 to simulate long sleep before enqueue.
    seagull::sched_groups[g_idle].vruntime = 0;
    seagull::sched_enqueue(g_idle, 303);
    let vr_idle = seagull::sched_group_vruntime(g_idle);
    assert(vr_idle > 0);
    assert(vr_idle + 2000000 >= vr_hi - 600000);

    // Drain remaining tasks and verify FIFO order within a single group.
    seagull::sched_init(1000);
    seagull::sched_enqueue(0, 10);
    seagull::sched_enqueue(0, 20);
    seagull::sched_enqueue(0, 30);
    let s1, g1, ok1 = seagull::sched_pick();
    let s2, g2, ok2 = seagull::sched_pick();
    let s3, g3, ok3 = seagull::sched_pick();
    let s4, g4, ok4 = seagull::sched_pick();
    assert(ok1 && s1 == 10 && g1 == 0);
    assert(ok2 && s2 == 20 && g2 == 0);
    assert(ok3 && s3 == 30 && g3 == 0);
    assert(!ok4 && g4 == 255);
    assert(!seagull::sched_has_ready());

    // Verify group table saturation returns 255 after 16 active groups.
    for i in 1..16 {
        let gid = seagull::sched_create_group(500, seagull::Latency.NotImportant);
        assert(gid == i as u8);
    }
    assert(seagull::sched_create_group(500, seagull::Latency.NotImportant) == 255);
    print("  [ok] CFS proportional sharing, idle clamp, FIFO, capacity");
}

fn test_latency_quota_and_preempt() {
    seagull::sched_init(2000); // 2000 us = 2_000_000 ns default

    let g_bulk = seagull::sched_create_group(100, seagull::Latency.NotImportant);
    let g_med  = seagull::sched_create_group(400, seagull::Latency.Matters { budget_us: 1000 });
    let g_ctrl = seagull::sched_create_group(1000, seagull::Latency.Matters { budget_us: 250 });

    assert(!seagull::sched_group_uses_latency_ring(g_bulk));
    assert(seagull::sched_group_uses_latency_ring(g_med));
    assert(seagull::sched_group_uses_latency_ring(g_ctrl));

    // Only bulk runnable => default 2000 us quota.
    seagull::sched_enqueue(g_bulk, 1);
    assert(seagull::sched_effective_quota_ns() == 2000000);

    // Medium latency group runnable => tightened to 1000 us.
    seagull::sched_enqueue(g_med, 2);
    assert(seagull::sched_effective_quota_ns() == 1000000);

    // Control latency group runnable => tightened to 250 us.
    seagull::sched_enqueue(g_ctrl, 3);
    assert(seagull::sched_effective_quota_ns() == 250000);

    // Preemption deadline uses the tightened 250 us quota.
    seagull::sched_begin_turn(10000000);
    assert(!seagull::need_preempt(0, 10000000));
    assert(!seagull::need_preempt(0, 10249999));
    assert(seagull::need_preempt(0, 10250000));

    // Drain g_ctrl (lowest/tied vruntime after g_bulk/g_med) and watch quota relax.
    // Pick all three: bulk (1), med (2), ctrl (3). Re-enqueue only med & bulk.
    let a1, ga1, _ = seagull::sched_pick();
    let a2, ga2, _ = seagull::sched_pick();
    let a3, ga3, _ = seagull::sched_pick();
    assert(a1 == 1 && ga1 == g_bulk);
    assert(a2 == 2 && ga2 == g_med);
    assert(a3 == 3 && ga3 == g_ctrl);
    assert(seagull::sched_effective_quota_ns() == 2000000);

    seagull::sched_enqueue(g_bulk, 1);
    seagull::sched_enqueue(g_med, 2);
    assert(seagull::sched_effective_quota_ns() == 1000000);

    // Reclaim watermarks: normal (<85%), high (>=85%), critical (>=95%).
    assert(seagull::reclaim_pressure(0, 100, 100, 100) == 0);
    assert(seagull::reclaim_pressure_counts(84, 100, 10, 100, 0, 100) == 0);
    assert(seagull::reclaim_pressure_counts(85, 100, 10, 100, 0, 100) == 1);
    assert(seagull::reclaim_pressure_counts(10, 100, 94, 100, 0, 100) == 1);
    assert(seagull::reclaim_pressure_counts(10, 100, 10, 100, 95, 100) == 2);
    assert(seagull::reclaim_pressure_counts(100, 100, 0, 0, 0, 0) == 2);

    // Live io_uring ring check for reclaim_pressure + need_preempt(ring, ...).
    let ring = seagull::ring_create(32, 8, 1024, 20, 1024, 4, 4096, 4, 4096, 16, true, false);
    if ring != 0 {
        assert(seagull::reclaim_pressure(ring, 20, 4, 4) == 0);
        // Latency ring has no CQEs yet, deadline in future -> no preempt.
        seagull::sched_begin_turn(5000000);
        assert(!seagull::need_preempt(ring, 5000000));

        // Allocate 17 of 20 small TX buffers (85%) -> HIGH (1), then 19 (95%) -> CRITICAL (2).
        var ids: u16[>..] = [];
        for i in 16 {
            let id = seagull::tx_alloc(ring, false);
            assert(id >= 0);
            ids.push(id as u16);
        }
        assert(seagull::reclaim_pressure(ring, 20, 4, 4) == 0); // 16/20 = 80%
        let id17 = seagull::tx_alloc(ring, false);
        assert(id17 >= 0);
        ids.push(id17 as u16);
        assert(seagull::reclaim_pressure(ring, 20, 4, 4) == 1); // 17/20 = 85%
        let id18 = seagull::tx_alloc(ring, false);
        let id19 = seagull::tx_alloc(ring, false);
        assert(id18 >= 0 && id19 >= 0);
        ids.push(id18 as u16);
        ids.push(id19 as u16);
        assert(seagull::reclaim_pressure(ring, 20, 4, 4) == 2); // 19/20 = 95%

        for id in ids { seagull::tx_free(ring, id); }
        assert(seagull::reclaim_pressure(ring, 20, 4, 4) == 0);
        seagull::ring_destroy(ring);
    }
    print("  [ok] Latency.Matters quota tightening, need_preempt, reclaim watermarks");
}

fn test_gate() {
    let gid = seagull::gate_create();
    assert(!seagull::gate_is_closed(gid));
    assert(seagull::gate_active(gid) == 0);

    assert(seagull::gate_enter(gid));
    assert(seagull::gate_enter(gid));
    assert(seagull::gate_active(gid) == 2);

    // Begin close while 2 holders active -> returns false (must wait), blocks new entrants.
    assert(!seagull::gate_begin_close(gid, 42, 7));
    assert(seagull::gate_is_closed(gid));
    assert(!seagull::gate_enter(gid));
    assert(seagull::gate_active(gid) == 2);

    // First leave -> still 1 active, no wake yet.
    var wake_slot: u32 = 0;
    var wake_gen: u32 = 0;
    assert(!seagull::gate_leave(gid, wake_slot, wake_gen));
    assert(seagull::gate_active(gid) == 1);

    // Second leave -> active reaches 0, wakes closer (42, 7).
    assert(seagull::gate_leave(gid, wake_slot, wake_gen));
    assert(seagull::gate_active(gid) == 0);
    assert(wake_slot == 42);
    assert(wake_gen == 7);

    // Already-empty gate drains immediately on begin_close.
    let g2 = seagull::gate_create();
    assert(seagull::gate_begin_close(g2, 99, 1));
    assert(seagull::gate_is_closed(g2));
    assert(!seagull::gate_enter(g2));

    // Coroutine gate_close: yields WaitGate when active > 0, resolves on Acquired.
    let g3 = seagull::gate_create();
    assert(seagull::gate_enter(g3));
    var f = seagull::gate_close { g3 };
    let w, more = resume(f, seagull::Event.Acquired);
    assert(more);
    assert(seagull::gate_is_closed(g3));
    match w {
        WaitGate wg => { assert(wg.gate_id == g3); },
        _ => { assert(false); },
    }
    let _, more2 = resume(f, seagull::Event.Acquired);
    assert(!more2);
    assert(result(f));

    // Coroutine gate_close fast-path when already drained (no yield).
    let g4 = seagull::gate_create();
    var f2 = seagull::gate_close { g4 };
    let _, more3 = resume(f2, seagull::Event.Acquired);
    assert(!more3);
    assert(result(f2));
    assert(seagull::gate_is_closed(g4));
    print("  [ok] Gate enter/leave/close drain + coro gate_close");
}

fn test_semaphore() {
    let sid = seagull::sem_create(10);
    assert(seagull::sem_available(sid) == 10);

    // Fast path acquire.
    assert(seagull::sem_try_acquire(sid, 6));
    assert(seagull::sem_available(sid) == 4);
    assert(!seagull::sem_try_acquire(sid, 5)); // not enough
    assert(seagull::sem_available(sid) == 4);

    // Enqueue FIFO waiters: W1 wants 6, W2 wants 2, W3 wants 5.
    seagull::sem_enqueue_waiter(sid, 6, 10, 1);
    seagull::sem_enqueue_waiter(sid, 2, 20, 2);
    seagull::sem_enqueue_waiter(sid, 5, 30, 3);

    // Strict FIFO: even though 4 >= 2, new try_acquire must fail while W1 is queued.
    assert(!seagull::sem_try_acquire(sid, 2));

    var out_slots: u32[>..] = [];
    var out_gens:  u32[>..] = [];

    // Release 1 unit -> total 5 < W1(6) -> 0 woken.
    let w0 = seagull::sem_release(sid, 1, out_slots, out_gens);
    assert(w0 == 0);
    assert(out_slots.len == 0);
    assert(seagull::sem_available(sid) == 5);

    // Release 4 units -> total 9 -> satisfies W1(6) leaving 3, then W2(2) leaving 1, stops at W3(5).
    let w1 = seagull::sem_release(sid, 4, out_slots, out_gens);
    assert(w1 == 2);
    assert(out_slots.len == 2);
    assert(out_slots[0] == 10 && out_gens[0] == 1);
    assert(out_slots[1] == 20 && out_gens[1] == 2);
    assert(seagull::sem_available(sid) == 1);

    // Release 4 more -> total 5 -> satisfies W3(5) leaving 0.
    out_slots.clear();
    out_gens.clear();
    let w2 = seagull::sem_release(sid, 4, out_slots, out_gens);
    assert(w2 == 1);
    assert(out_slots.len == 1);
    assert(out_slots[0] == 30 && out_gens[0] == 3);
    assert(seagull::sem_available(sid) == 0);

    // Coroutine sem_acquire: slow path yields WaitSem, then wakes on Acquired / TimedOut.
    var cf1 = seagull::sem_acquire { sid, 3, 500 };
    let sw, smore = resume(cf1, seagull::Event.Acquired);
    assert(smore);
    match sw {
        WaitSem ws => {
            assert(ws.sem_id == sid);
            assert(ws.units == 3);
            assert(ws.timeout_ms == 500);
        },
        _ => { assert(false); },
    }
    let _, smore2 = resume(cf1, seagull::Event.TimedOut);
    assert(!smore2);
    assert(!result(cf1));

    // Coroutine sem_acquire fast path when units are available.
    let _ = seagull::sem_release(sid, 5, out_slots, out_gens);
    var cf2 = seagull::sem_acquire { sid, 3, 0 };
    let _, smore3 = resume(cf2, seagull::Event.Acquired);
    assert(!smore3);
    assert(result(cf2));
    assert(seagull::sem_available(sid) == 2);
    print("  [ok] Semaphore backpressure, strict FIFO wakeups + coro sem_acquire");
}

fn test_chan() {
    let cid = seagull::chan_create();
    var out_slots: u32[>..] = [];
    var out_gens:  u32[>..] = [];

    // Empty recv fails.
    let _, ok0 = seagull::chan_try_recv(cid);
    assert(!ok0);

    // Enqueue 2 rx waiters, then send 1 value -> wakes exactly the first FIFO waiter.
    seagull::chan_enqueue_rx(cid, 55, 11);
    seagull::chan_enqueue_rx(cid, 66, 22);
    assert(seagull::chan_try_send(cid, 0xCAFE, out_slots, out_gens));
    assert(out_slots.len == 1);
    assert(out_slots[0] == 55 && out_gens[0] == 11);

    // Second send wakes the second waiter.
    assert(seagull::chan_try_send(cid, 0xBEEF, out_slots, out_gens));
    assert(out_slots.len == 2);
    assert(out_slots[1] == 66 && out_gens[1] == 22);

    // Recv returns FIFO order.
    let v1, ok1 = seagull::chan_try_recv(cid);
    let v2, ok2 = seagull::chan_try_recv(cid);
    assert(ok1 && v1 == 0xCAFE);
    assert(ok2 && v2 == 0xBEEF);

    // Fill ring buffer to capacity (64) and wrap around to verify modulo indexing.
    out_slots.clear();
    out_gens.clear();
    for i in 0..64 {
        assert(seagull::chan_try_send(cid, (i + 1000) as u64, out_slots, out_gens));
    }
    assert(!seagull::chan_try_send(cid, 9999, out_slots, out_gens)); // full

    for i in 0..32 {
        let v, ok = seagull::chan_try_recv(cid);
        assert(ok && v == (i + 1000) as u64);
    }
    for i in 64..96 {
        assert(seagull::chan_try_send(cid, (i + 1000) as u64, out_slots, out_gens));
    }
    for i in 32..96 {
        let v, ok = seagull::chan_try_recv(cid);
        assert(ok && v == (i + 1000) as u64);
    }
    assert(seagull::chan_len(cid) == 0);

    // Enqueue waiters and close -> wakes all waiters, blocks future sends.
    seagull::chan_enqueue_rx(cid, 77, 3);
    seagull::chan_enqueue_rx(cid, 88, 4);
    out_slots.clear();
    out_gens.clear();
    seagull::chan_close(cid, out_slots, out_gens);
    assert(seagull::chan_is_closed(cid));
    assert(out_slots.len == 2);
    assert(out_slots[0] == 77 && out_gens[0] == 3);
    assert(out_slots[1] == 88 && out_gens[1] == 4);
    assert(!seagull::chan_try_send(cid, 123, out_slots, out_gens));
    print("  [ok] Chan FIFO send/recv, wraparound, rx wakeups, close");
}

fn main() {
    print("Running seagull sched + sync tests...");
    test_cfs_proportional_sharing();
    test_latency_quota_and_preempt();
    test_gate();
    test_semaphore();
    test_chan();
    print("All sched + sync tests passed!");
}
