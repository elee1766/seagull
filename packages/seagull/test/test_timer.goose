// Unit tests for the 4-level x 64-slot (1 ms tick) hierarchical timer wheel.
import std;
import seagull from "..";
import seagull.timer;

struct TaskSlot {
    id:    u32,
    timer: seagull::TimerEntry&<u32 in seagull::timers.items>?,
}

fn ms(v: u64) -> u64 {
    return v * 1_000_000;
}

fn contains_pair(slots: u32[>..]&, gens: u32[>..]&, target_slot: u32, target_gen: u32) -> bool {
    for i in slots.len {
        if slots[i] == target_slot && gens[i] == target_gen {
            return true;
        }
    }
    return false;
}

fn test_l0_basic() {
    seagull::timer_init(ms(1000));
    assert(seagull::timer_active_count() == 0);
    assert(seagull::timer_next_deadline_ns(ms(1000)) == 0);

    let _t1 .= seagull::timer_arm(1, 10, 101);
    let _t5 .= seagull::timer_arm(5, 20, 202);
    let _t63 .= seagull::timer_arm(63, 30, 303);
    assert(seagull::timer_active_count() == 3);
    assert(seagull::timer_next_deadline_ns(ms(1000)) == ms(1));

    var slots: u32[>..] = [];
    var gens: u32[>..] = [];

    // Same ms and backward clock: nothing fires
    assert(seagull::timer_tick(ms(1000), slots, gens) == 0);
    assert(seagull::timer_tick(ms(999), slots, gens) == 0);
    assert(slots.len == 0);

    // Advance +1 ms -> t1 fires
    assert(seagull::timer_tick(ms(1001), slots, gens) == 1);
    assert(slots.len == 1 && slots[0] == 10 && gens[0] == 101);
    assert(seagull::timer_active_count() == 2);
    assert(seagull::timer_next_deadline_ns(ms(1001)) == ms(4));

    // Advance to +4 ms -> nothing fires yet
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(1004), slots, gens) == 0);
    assert(seagull::timer_next_deadline_ns(ms(1004)) == ms(1));

    // Advance to +5 ms -> t5 fires
    assert(seagull::timer_tick(ms(1005), slots, gens) == 1);
    assert(slots.len == 1 && slots[0] == 20 && gens[0] == 202);
    assert(seagull::timer_active_count() == 1);
    assert(seagull::timer_next_deadline_ns(ms(1005)) == ms(58));

    // Advance to +62 ms -> nothing fires yet
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(1062), slots, gens) == 0);
    assert(seagull::timer_next_deadline_ns(ms(1062)) == ms(1));

    // Advance to +63 ms -> t63 fires
    assert(seagull::timer_tick(ms(1063), slots, gens) == 1);
    assert(slots.len == 1 && slots[0] == 30 && gens[0] == 303);
    assert(seagull::timer_active_count() == 0);
    assert(seagull::timer_next_deadline_ns(ms(1063)) == 0);
}

fn test_cascades_l1_l2_l3() {
    // Non-zero, unaligned start time to catch boundary/wrap bugs.
    let base: u64 = 50;
    seagull::timer_init(ms(base));

    let _t64 .= seagull::timer_arm(64, 1, 11);           // L1
    let _t500 .= seagull::timer_arm(500, 2, 22);         // L1
    let _t4095 .= seagull::timer_arm(4095, 5, 55);       // L1 upper boundary
    let _t4096 .= seagull::timer_arm(4096, 6, 66);       // L2 lower boundary
    let _t5000 .= seagull::timer_arm(5000, 3, 33);       // L2
    let _t262143 .= seagull::timer_arm(262143, 7, 77);   // L2 upper boundary
    let _t262144 .= seagull::timer_arm(262144, 8, 88);   // L3 lower boundary
    let _t300000 .= seagull::timer_arm(300000, 4, 44);   // L3
    assert(seagull::timer_active_count() == 8);
    assert(seagull::timer_next_deadline_ns(ms(base)) == ms(64));

    var slots: u32[>..] = [];
    var gens: u32[>..] = [];

    // 64 ms (L1)
    assert(seagull::timer_tick(ms(base + 63), slots, gens) == 0);
    assert(seagull::timer_next_deadline_ns(ms(base + 63)) == ms(1));
    assert(seagull::timer_tick(ms(base + 64), slots, gens) == 1);
    assert(slots[0] == 1 && gens[0] == 11);
    assert(seagull::timer_next_deadline_ns(ms(base + 64)) == ms(436));

    // 500 ms (L1)
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(base + 499), slots, gens) == 0);
    assert(seagull::timer_tick(ms(base + 500), slots, gens) == 1);
    assert(slots[0] == 2 && gens[0] == 22);

    // 4095 ms (L1 max) & 4096 ms (L2 min)
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(base + 4094), slots, gens) == 0);
    assert(seagull::timer_tick(ms(base + 4095), slots, gens) == 1);
    assert(slots[0] == 5 && gens[0] == 55);
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(base + 4096), slots, gens) == 1);
    assert(slots[0] == 6 && gens[0] == 66);

    // 5000 ms (L2)
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(base + 4999), slots, gens) == 0);
    assert(seagull::timer_tick(ms(base + 5000), slots, gens) == 1);
    assert(slots[0] == 3 && gens[0] == 33);

    // 262143 ms (L2 max) & 262144 ms (L3 min)
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(base + 262142), slots, gens) == 0);
    assert(seagull::timer_tick(ms(base + 262143), slots, gens) == 1);
    assert(slots[0] == 7 && gens[0] == 77);
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(base + 262144), slots, gens) == 1);
    assert(slots[0] == 8 && gens[0] == 88);

    // 300000 ms (L3)
    slots.clear();
    gens.clear();
    assert(seagull::timer_tick(ms(base + 299999), slots, gens) == 0);
    assert(seagull::timer_next_deadline_ns(ms(base + 299999)) == ms(1));
    assert(seagull::timer_tick(ms(base + 300000), slots, gens) == 1);
    assert(slots[0] == 4 && gens[0] == 44);
    assert(seagull::timer_active_count() == 0);
    assert(seagull::timer_next_deadline_ns(ms(base + 300000)) == 0);

    // Idle huge jump (10 hours) is O(1) when timer_active == 0
    assert(seagull::timer_tick(ms(base + 36_300_000), slots, gens) == 0);
    assert(seagull::timer_now_ms == base + 36_300_000);
}

fn test_boundary_start_times() {
    // Start right before a level wrap: base = 63, arm 1, 63, 64, 4095.
    let base: u64 = 63;
    seagull::timer_init(ms(base));
    let _a .= seagull::timer_arm(1, 1, 1);
    let _b .= seagull::timer_arm(63, 2, 2);
    let _c .= seagull::timer_arm(64, 3, 3);
    let _d .= seagull::timer_arm(4095, 4, 4);

    var slots: u32[>..] = [];
    var gens: u32[>..] = [];

    assert(seagull::timer_tick(ms(base + 1), slots, gens) == 1 && slots[0] == 1);
    slots.clear(); gens.clear();
    assert(seagull::timer_tick(ms(base + 62), slots, gens) == 0);
    assert(seagull::timer_tick(ms(base + 63), slots, gens) == 1 && slots[0] == 2);
    slots.clear(); gens.clear();
    assert(seagull::timer_tick(ms(base + 64), slots, gens) == 1 && slots[0] == 3);
    slots.clear(); gens.clear();
    assert(seagull::timer_tick(ms(base + 4094), slots, gens) == 0);
    assert(seagull::timer_tick(ms(base + 4095), slots, gens) == 1 && slots[0] == 4);
    assert(seagull::timer_active_count() == 0);
}

fn test_cancel_and_same_bucket() {
    seagull::timer_init(ms(0));

    // Insert 4 timers in the exact same L0 bucket (delay = 10 ms):
    // list order (head -> tail): d -> c -> b -> a
    let a .= seagull::timer_arm(10, 1, 10);
    let b .= seagull::timer_arm(10, 2, 20);
    let c .= seagull::timer_arm(10, 3, 30);
    let d .= seagull::timer_arm(10, 4, 40);
    assert(seagull::timer_active_count() == 4);

    // Cancel middle (b), head (d), and idempotent re-cancel of b
    seagull::timer_cancel(b);
    seagull::timer_cancel(b); // idempotent
    seagull::timer_cancel(d);
    assert(seagull::timer_active_count() == 2);

    var slots: u32[>..] = [];
    var gens: u32[>..] = [];
    assert(seagull::timer_tick(ms(10), slots, gens) == 2);
    assert(slots.len == 2);
    assert(contains_pair(slots, gens, 1, 10));
    assert(contains_pair(slots, gens, 3, 30));
    assert(!contains_pair(slots, gens, 2, 20));
    assert(!contains_pair(slots, gens, 4, 40));
    assert(seagull::timer_active_count() == 0);

    // Cancel after expiry is also idempotent
    seagull::timer_cancel(a);
    seagull::timer_cancel(c);
    assert(seagull::timer_active_count() == 0);

    // Store TimerEntry& into a caller's base-relative pool reference field
    var task = TaskSlot { id: 99, timer: null };
    task.timer .= seagull::timer_arm(5000, 99, 1);
    assert(seagull::timer_active_count() == 1);
    let stored = task.timer;
    assert(stored != null);
    if stored {
        seagull::timer_cancel(stored);
    }
    task.timer .= null;
    assert(seagull::timer_active_count() == 0);
    assert(seagull::timer_next_deadline_ns(ms(10)) == 0);

    // Cancel tail and sole remaining element in L2 bucket
    let x .= seagull::timer_arm(5000, 5, 50);
    let y .= seagull::timer_arm(5000, 6, 60);
    seagull::timer_cancel(x); // tail
    assert(seagull::timer_active_count() == 1);
    seagull::timer_cancel(y); // sole remaining element
    assert(seagull::timer_active_count() == 0);
    assert(seagull::timer_next_deadline_ns(ms(10)) == 0);
}

fn test_next_deadline_cross_level_and_clamping() {
    // At t=10, arm L1 timer at +64 (deadline=74).
    // Advance to t=50 (L1 bucket 1 has NOT cascaded yet).
    // At t=50, arm L0 timer at +50 (deadline=100).
    // Earliest pending timer MUST be 74 (in L1), NOT 100 (in L0)!
    seagull::timer_init(ms(10));
    let _l1 .= seagull::timer_arm(64, 1, 1);
    var slots: u32[>..] = [];
    var gens: u32[>..] = [];
    assert(seagull::timer_tick(ms(50), slots, gens) == 0);
    let _l0 .= seagull::timer_arm(50, 2, 2);
    assert(seagull::timer_next_deadline_ns(ms(50)) == ms(24));

    // Sub-millisecond clamping: 73.8 ms -> remaining 0.2 ms clamps to 1_000_000 ns
    assert(seagull::timer_next_deadline_ns(73_800_000) == 1_000_000);
    // Past deadline also clamps to 1_000_000 ns (non-zero since active > 0)
    assert(seagull::timer_next_deadline_ns(ms(80)) == 1_000_000);
    // Mid-millisecond exact difference: 70.25 ms -> 3.75 ms
    assert(seagull::timer_next_deadline_ns(70_250_000) == 3_750_000);
}

fn test_zero_delay_and_slot_reuse() {
    seagull::timer_init(ms(500));

    // 0-delay timer fires immediately on same-ms tick
    let _z .= seagull::timer_arm(0, 77, 777);
    assert(seagull::timer_active_count() == 1);
    assert(seagull::timer_next_deadline_ns(ms(500)) == 1_000_000);
    var slots: u32[>..] = [];
    var gens: u32[>..] = [];
    assert(seagull::timer_tick(ms(500), slots, gens) == 1);
    assert(slots[0] == 77 && gens[0] == 777);
    assert(seagull::timer_active_count() == 0);

    // Slot reuse across 50 rounds WITHOUT timer_init (pure free_ref/alloc_ref reuse)
    let len_before = seagull::timers.items.len;
    var cur_ms: u64 = 500;
    for round in 50 {
        let h1 .= seagull::timer_arm(5, 1, round as u32);
        let _h2 .= seagull::timer_arm(10, 2, round as u32);
        let _h3 .= seagull::timer_arm(70, 3, round as u32); // L1 cascade too
        seagull::timer_cancel(h1);
        slots.clear();
        gens.clear();
        cur_ms += 80;
        assert(seagull::timer_tick(ms(cur_ms), slots, gens) == 2);
        assert(contains_pair(slots, gens, 2, round as u32));
        assert(contains_pair(slots, gens, 3, round as u32));
        assert(seagull::timer_active_count() == 0);
    }
    // Pool must reuse freed slots instead of growing by 150 entries.
    assert(seagull::timers.items.len <= len_before + 3);
}

fn main() {
    test_l0_basic();
    test_cascades_l1_l2_l3();
    test_boundary_start_times();
    test_cancel_and_same_bucket();
    test_next_deadline_cross_level_and_clamping();
    test_zero_delay_and_slot_reuse();
    print("test_timer: all tests passed");
}
