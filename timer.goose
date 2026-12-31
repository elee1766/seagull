// 4-level x 64-slot (1 ms tick) hierarchical timer wheel using 4-byte
// base-relative pool references (TimerEntry&<u32 in timers.items>?).
namespace seagull;
import std;
import slot_pool;
import types;

const TIMER_WHEEL_BITS:   u64 = 6;
const TIMER_WHEEL_SLOTS:  u64 = 64;
const TIMER_WHEEL_MASK:   u64 = 63;
const TIMER_LEVEL_COUNT:  u64 = 4;
const TIMER_BUCKET_COUNT: i64 = 256;

const TIMER_L0_SPAN: u64 = 64;          // 64 ms
const TIMER_L1_SPAN: u64 = 4096;        // 4.096 s
const TIMER_L2_SPAN: u64 = 262144;      // 262.144 s (~4.37 min)
const NS_PER_MS:     u64 = 1_000_000;

struct TimerEntry {
    deadline_ms: u64,
    task_slot:   u32,
    gen:         u32,
    bucket:      u16,       // 0..255 (level * 64 + idx)
    active:      bool,
    prev:        TimerEntry&<u32 in timers.items>?,
    next:        TimerEntry&<u32 in timers.items>?,
}

var timers:        slot_pool<TimerEntry> = slot_pool<TimerEntry> { .. };
var timer_buckets: (TimerEntry&<u32 in timers.items>?)[256] = [null; 256];
var timer_now_ms:  u64 = 0;
var timer_active:  u32 = 0;

checkfree inline fn timer_compute_bucket(deadline_ms: u64, now_ms: u64) -> u8 {
    if deadline_ms <= now_ms {
        return (now_ms & TIMER_WHEEL_MASK) as u8;
    }
    let delta = deadline_ms - now_ms;
    if delta < TIMER_L0_SPAN {
        return (deadline_ms & TIMER_WHEEL_MASK) as u8;
    } else if delta < TIMER_L1_SPAN {
        return (64 + ((deadline_ms >> 6) & TIMER_WHEEL_MASK)) as u8;
    } else if delta < TIMER_L2_SPAN {
        return (128 + ((deadline_ms >> 12) & TIMER_WHEEL_MASK)) as u8;
    } else {
        return (192 + ((deadline_ms >> 18) & TIMER_WHEEL_MASK)) as u8;
    }
}

checkfree fn timer_link_bucket(t: TimerEntry&, b: u8) {
    t.bucket = b;
    t.prev .= null;
    let head = timer_buckets[b];
    t.next .= head;
    if head {
        head.prev .= t;
    }
    timer_buckets[b] .= t;
}

checkfree fn timer_unlink_bucket(t: TimerEntry&) {
    let p = t.prev;
    let n = t.next;
    if p {
        p.next .= n;
    } else {
        let b = (t.bucket & 0xFF) as u8;
        timer_buckets[b] .= n;
    }
    if n {
        n.prev .= p;
    }
    t.prev .= null;
    t.next .= null;
}

checkfree fn timer_cascade_bucket(b: u8) {
    var cur: TimerEntry&? = timer_buckets[b];
    timer_buckets[b] .= null;
    while cur {
        let next: TimerEntry&? = cur.next;
        let dst = timer_compute_bucket(cur.deadline_ms, timer_now_ms);
        timer_link_bucket(cur, dst);
        cur .= next;
    }
}

checkfree fn timer_bucket_min_deadline(b: u8, best_ms: u64) -> u64 {
    var best = best_ms;
    var cur: TimerEntry&? = timer_buckets[b];
    while cur {
        if cur.deadline_ms < best {
            best = cur.deadline_ms;
        }
        cur .= cur.next;
    }
    return best;
}

checkfree fn timer_drain_bucket(b: u8, out_slots: u32[>..]&, out_gens: u32[>..]&) -> u32 {
    var cur: TimerEntry&? = timer_buckets[b];
    if !cur {
        return 0;
    }
    timer_buckets[b] .= null;
    var fired: u32 = 0;
    while cur {
        let next: TimerEntry&? = cur.next;
        cur.prev .= null;
        cur.next .= null;
        cur.active = false;
        out_slots.push(cur.task_slot);
        out_gens.push(cur.gen);
        timer_active -= 1;
        timers.free_ref(cur);
        fired += 1;
        cur .= next;
    }
    return fired;
}

checkfree fn timer_init(now_ns: u64) {
    for i in 256 {
        timer_buckets[i] .= null;
    }
    for &e in timers.items {
        e.active = false;
        e.prev .= null;
        e.next .= null;
    }
    timers.recycle_all();
    timer_now_ms = now_ns / NS_PER_MS;
    timer_active = 0;
}

fn timer_arm(delay_ms: u32, task_slot: u32, gen: u32) -> TimerEntry& {
    let deadline = timer_now_ms + delay_ms;
    let b = timer_compute_bucket(deadline, timer_now_ms);
    let t .= timers.alloc_ref(TimerEntry {
        deadline_ms: deadline,
        task_slot:   task_slot,
        gen:         gen,
        bucket:      b,
        active:      true,
        prev:        null,
        next:        null,
    });
    timer_link_bucket(t, b);
    timer_active += 1;
    return t;
}

checkfree fn timer_cancel(t: TimerEntry&) {
    if !t.active {
        return;
    }
    timer_unlink_bucket(t);
    t.active = false;
    timer_active -= 1;
    timers.free_ref(t);
}

checkfree fn timer_tick(now_ns: u64, out_slots: u32[>..]&, out_gens: u32[>..]&) -> u32 {
    let target_ms = now_ns / NS_PER_MS;
    if target_ms < timer_now_ms {
        return 0;
    }
    if timer_active == 0 {
        timer_now_ms = target_ms;
        return 0;
    }
    var fired: u32 = 0;
    // Drain any 0-delay timers already due at current timer_now_ms.
    let cur_b = (timer_now_ms & TIMER_WHEEL_MASK) as u8;
    fired += timer_drain_bucket(cur_b, out_slots, out_gens);

    while timer_now_ms < target_ms {
        if timer_active == 0 {
            timer_now_ms = target_ms;
            break;
        }
        timer_now_ms += 1;
        let idx0 = timer_now_ms & TIMER_WHEEL_MASK;
        if idx0 == 0 {
            let idx1 = (timer_now_ms >> 6) & TIMER_WHEEL_MASK;
            timer_cascade_bucket((64 + idx1) as u8);
            if idx1 == 0 {
                let idx2 = (timer_now_ms >> 12) & TIMER_WHEEL_MASK;
                timer_cascade_bucket((128 + idx2) as u8);
                if idx2 == 0 {
                    let idx3 = (timer_now_ms >> 18) & TIMER_WHEEL_MASK;
                    timer_cascade_bucket((192 + idx3) as u8);
                }
            }
        }
        fired += timer_drain_bucket(idx0 as u8, out_slots, out_gens);
    }
    return fired;
}

checkfree fn timer_next_deadline_ns(now_ns: u64) -> u64 {
    if timer_active == 0 {
        return 0;
    }
    let max_u64: u64 = 0xFFFFFFFFFFFFFFFF;
    var best_ms: u64 = max_u64;

    // Level 0: scan 0..63 ticks ahead from timer_now_ms (1 ms per slot).
    for off in 64 {
        let b = ((timer_now_ms + (off as u64)) & TIMER_WHEEL_MASK) as u8;
        if timer_buckets[b] != null {
            best_ms = timer_bucket_min_deadline(b, best_ms);
            break;
        }
    }

    // Level 1: only relevant if best_ms > next L1 cascade boundary.
    let q1_base = (timer_now_ms >> 6) + 1;
    if best_ms > (q1_base << 6) {
        for off in 64 {
            let slot_start = (q1_base + (off as u64)) << 6;
            if slot_start >= best_ms {
                break;
            }
            let b = (64 + ((q1_base + (off as u64)) & TIMER_WHEEL_MASK)) as u8;
            if timer_buckets[b] != null {
                best_ms = timer_bucket_min_deadline(b, best_ms);
                break;
            }
        }
    }

    // Level 2: only relevant if best_ms > next L2 cascade boundary.
    let q2_base = (timer_now_ms >> 12) + 1;
    if best_ms > (q2_base << 12) {
        for off in 64 {
            let slot_start = (q2_base + (off as u64)) << 12;
            if slot_start >= best_ms {
                break;
            }
            let b = (128 + ((q2_base + (off as u64)) & TIMER_WHEEL_MASK)) as u8;
            if timer_buckets[b] != null {
                best_ms = timer_bucket_min_deadline(b, best_ms);
                break;
            }
        }
    }

    // Level 3: only relevant if best_ms > next L3 cascade boundary.
    // Timers with delta >= 2^24 ms wrap in L3, so scan until slot_start >= best_ms.
    let q3_base = (timer_now_ms >> 18) + 1;
    if best_ms > (q3_base << 18) {
        for off in 64 {
            let slot_start = (q3_base + (off as u64)) << 18;
            if slot_start >= best_ms {
                break;
            }
            let b = (192 + ((q3_base + (off as u64)) & TIMER_WHEEL_MASK)) as u8;
            if timer_buckets[b] != null {
                best_ms = timer_bucket_min_deadline(b, best_ms);
            }
        }
    }

    if best_ms == max_u64 {
        return 0;
    }
    let deadline_ns = best_ms * NS_PER_MS;
    if deadline_ns <= now_ns {
        return NS_PER_MS;
    }
    let rem_ns = deadline_ns - now_ns;
    if rem_ns < NS_PER_MS {
        return NS_PER_MS;
    }
    return rem_ns;
}

checkfree fn timer_active_count() -> u32 {
    return timer_active;
}
