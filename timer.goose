// 4-level x 64-slot (1 ms tick) hierarchical timer wheel using flat u32-indexed
// intrusive lists (100% thread_fn-safe per-shard state, zero root globals).
namespace seagull;
import std;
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

const TIMER_NONE: u32 = 0xFFFFFFFF;

struct TimerEntry {
    deadline_ms: u64,
    task_slot:   u32,
    gen:         u32,
    bucket:      u16,       // 0..255 (level * 64 + idx)
    active:      bool,
    prev:        u32,
    next:        u32,
}

var timer_nodes:   TimerEntry[>..] = [];
var timer_free:    u32[>..]        = [];
var timer_buckets: u32[256]        = [TIMER_NONE; 256];
var timer_now_ms:  u64             = 0;
var timer_active:  u32             = 0;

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

fn timer_link_bucket(tid: u32, b: u8) {
    let head = timer_buckets[b];
    timer_nodes[tid].bucket = b;
    timer_nodes[tid].prev = TIMER_NONE;
    timer_nodes[tid].next = head;
    if head != TIMER_NONE {
        timer_nodes[head].prev = tid;
    }
    timer_buckets[b] = tid;
}

fn timer_unlink_bucket(tid: u32) {
    let p = timer_nodes[tid].prev;
    let n = timer_nodes[tid].next;
    if p != TIMER_NONE {
        timer_nodes[p].next = n;
    } else {
        let b = (timer_nodes[tid].bucket & 0xFF) as u8;
        timer_buckets[b] = n;
    }
    if n != TIMER_NONE {
        timer_nodes[n].prev = p;
    }
    timer_nodes[tid].prev = TIMER_NONE;
    timer_nodes[tid].next = TIMER_NONE;
}

fn timer_cascade_bucket(b: u8) {
    var cur = timer_buckets[b];
    timer_buckets[b] = TIMER_NONE;
    while cur != TIMER_NONE {
        let next = timer_nodes[cur].next;
        let dst = timer_compute_bucket(timer_nodes[cur].deadline_ms, timer_now_ms);
        timer_link_bucket(cur, dst);
        cur = next;
    }
}

fn timer_bucket_min_deadline(b: u8, best_ms: u64) -> u64 {
    var best = best_ms;
    var cur = timer_buckets[b];
    while cur != TIMER_NONE {
        if timer_nodes[cur].deadline_ms < best {
            best = timer_nodes[cur].deadline_ms;
        }
        cur = timer_nodes[cur].next;
    }
    return best;
}

fn timer_drain_bucket(b: u8, out_slots: u32[>..]&, out_gens: u32[>..]&) -> u32 {
    var cur = timer_buckets[b];
    if cur == TIMER_NONE {
        return 0;
    }
    timer_buckets[b] = TIMER_NONE;
    var fired: u32 = 0;
    while cur != TIMER_NONE {
        let next = timer_nodes[cur].next;
        timer_nodes[cur].prev = TIMER_NONE;
        timer_nodes[cur].next = TIMER_NONE;
        timer_nodes[cur].active = false;
        out_slots.push(timer_nodes[cur].task_slot);
        out_gens.push(timer_nodes[cur].gen);
        timer_active -= 1;
        timer_free.push(cur);
        fired += 1;
        cur = next;
    }
    return fired;
}

fn timer_init(now_ns: u64) {
    for i in 256 {
        timer_buckets[i] = TIMER_NONE;
    }
    timer_nodes.clear();
    timer_free.clear();
    timer_now_ms = now_ns / NS_PER_MS;
    timer_active = 0;
}

fn timer_arm(delay_ms: u32, task_slot: u32, gen: u32) -> u32 {
    let deadline = timer_now_ms + delay_ms;
    let b = timer_compute_bucket(deadline, timer_now_ms);
    var tid: u32 = 0;
    if timer_free.len > 0 {
        tid = timer_free.pop();
        timer_nodes[tid] = TimerEntry {
            deadline_ms: deadline,
            task_slot:   task_slot,
            gen:         gen,
            bucket:      b,
            active:      true,
            prev:        TIMER_NONE,
            next:        TIMER_NONE,
        };
    } else {
        tid = timer_nodes.len as u32;
        timer_nodes.push(TimerEntry {
            deadline_ms: deadline,
            task_slot:   task_slot,
            gen:         gen,
            bucket:      b,
            active:      true,
            prev:        TIMER_NONE,
            next:        TIMER_NONE,
        });
    }
    timer_link_bucket(tid, b);
    timer_active += 1;
    return tid;
}

fn timer_cancel(tid: u32) {
    if tid == TIMER_NONE || tid >= timer_nodes.len {
        return;
    }
    if !timer_nodes[tid].active {
        return;
    }
    timer_unlink_bucket(tid);
    timer_nodes[tid].active = false;
    timer_active -= 1;
    timer_free.push(tid);
}

fn timer_tick(now_ns: u64, out_slots: u32[>..]&, out_gens: u32[>..]&) -> u32 {
    let target_ms = now_ns / NS_PER_MS;
    if target_ms < timer_now_ms {
        return 0;
    }
    if timer_active == 0 {
        timer_now_ms = target_ms;
        return 0;
    }
    var fired: u32 = 0;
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

fn timer_next_deadline_ns(now_ns: u64) -> u64 {
    if timer_active == 0 {
        return 0;
    }
    let max_u64: u64 = 0xFFFFFFFFFFFFFFFF;
    var best_ms: u64 = max_u64;

    for off in 64 {
        let b = ((timer_now_ms + (off as u64)) & TIMER_WHEEL_MASK) as u8;
        if timer_buckets[b] != TIMER_NONE {
            best_ms = timer_bucket_min_deadline(b, best_ms);
            break;
        }
    }

    let q1_base = (timer_now_ms >> 6) + 1;
    if best_ms > (q1_base << 6) {
        for off in 64 {
            let slot_start = (q1_base + (off as u64)) << 6;
            if slot_start >= best_ms {
                break;
            }
            let b = (64 + ((q1_base + (off as u64)) & TIMER_WHEEL_MASK)) as u8;
            if timer_buckets[b] != TIMER_NONE {
                best_ms = timer_bucket_min_deadline(b, best_ms);
                break;
            }
        }
    }

    let q2_base = (timer_now_ms >> 12) + 1;
    if best_ms > (q2_base << 12) {
        for off in 64 {
            let slot_start = (q2_base + (off as u64)) << 12;
            if slot_start >= best_ms {
                break;
            }
            let b = (128 + ((q2_base + (off as u64)) & TIMER_WHEEL_MASK)) as u8;
            if timer_buckets[b] != TIMER_NONE {
                best_ms = timer_bucket_min_deadline(b, best_ms);
                break;
            }
        }
    }

    let q3_base = (timer_now_ms >> 18) + 1;
    if best_ms > (q3_base << 18) {
        for off in 64 {
            let slot_start = (q3_base + (off as u64)) << 18;
            if slot_start >= best_ms {
                break;
            }
            let b = (192 + ((q3_base + (off as u64)) & TIMER_WHEEL_MASK)) as u8;
            if timer_buckets[b] != TIMER_NONE {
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
