// CFS fair-share scheduling groups, Glommio Latency budgets, cooperative preemption,
// and Seastar-style memory_reclaimer slab watermark helpers.
namespace seagull;
import std;
import slot_pool;
import types;
import uring;

const MAX_SCHED_GROUPS: i64 = 16;

const PRESSURE_NORMAL:   u8 = 0;
const PRESSURE_HIGH:     u8 = 1;
const PRESSURE_CRITICAL: u8 = 2;

struct ReadyNode {
    task_slot: u32,
    next:      ReadyNode&<u32 in ready_nodes.items>?,
}

var ready_nodes: slot_pool<ReadyNode> = slot_pool<ReadyNode> { .. };

struct SchedGroup {
    active:    bool,
    shares:    u32,
    latency:   Latency,
    vruntime:  u64,
    run_ns:    u64,
    ready_len: u32,
    head:      ReadyNode&<u32 in ready_nodes.items>?,
    tail:      ReadyNode&<u32 in ready_nodes.items>?,
}

var sched_groups: SchedGroup[16] = [
    SchedGroup {
        active:    false,
        shares:    1000,
        latency:   Latency.NotImportant,
        vruntime:  0,
        run_ns:    0,
        ready_len: 0,
        head:      null,
        tail:      null,
    }; 16
];

var sched_default_quota_ns: u64 = 500000; // 500 us default
var sched_min_vruntime:     u64 = 0;
var sched_total_ready:      u32 = 0;
var sched_turn_deadline_ns: u64 = 0;

// Initializes group 0 (default, shares=1000, Latency.NotImportant) and resets scheduler state.
fn sched_init(default_quota_us: u32) {
    sched_default_quota_ns = (default_quota_us as u64) * 1000;
    sched_min_vruntime = 0;
    sched_total_ready = 0;
    sched_turn_deadline_ns = 0;
    ready_nodes.recycle_all();

    for i in 0..MAX_SCHED_GROUPS {
        sched_groups[i] = SchedGroup {
            active:    false,
            shares:    1000,
            latency:   Latency.NotImportant,
            vruntime:  0,
            run_ns:    0,
            ready_len: 0,
            head:      null,
            tail:      null,
        };
    }

    sched_groups[0].active = true;
    sched_groups[0].shares = 1000;
    sched_groups[0].latency = Latency.NotImportant;
}

// Allocates a scheduling group ID in 0..15, or returns 255 if full.
fn sched_create_group(shares: u32, latency: Latency) -> u8 {
    let eff_shares: u32 = if shares == 0 { 1 } else { shares };
    for i in 0..MAX_SCHED_GROUPS {
        if !sched_groups[i].active {
            sched_groups[i] = SchedGroup {
                active:    true,
                shares:    eff_shares,
                latency:   latency,
                vruntime:  sched_min_vruntime,
                run_ns:    0,
                ready_len: 0,
                head:      null,
                tail:      null,
            };
            return i as u8;
        }
    }
    return 255;
}

checkfree fn sched_group_uses_latency_ring(gid: u8) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= MAX_SCHED_GROUPS { return false; }
    let g .= sched_groups[idx];
    if !g.active { return false; }
    return match g.latency {
        NotImportant => false,
        Matters      => true,
    };
}

checkfree fn sched_group_run_ns(gid: u8) -> u64 {
    let idx = gid as i64;
    if idx < 0 || idx >= MAX_SCHED_GROUPS { return 0; }
    return sched_groups[idx].run_ns;
}

checkfree fn sched_group_vruntime(gid: u8) -> u64 {
    let idx = gid as i64;
    if idx < 0 || idx >= MAX_SCHED_GROUPS { return 0; }
    return sched_groups[idx].vruntime;
}

checkfree fn sched_group_ready_len(gid: u8) -> u32 {
    let idx = gid as i64;
    if idx < 0 || idx >= MAX_SCHED_GROUPS { return 0; }
    return sched_groups[idx].ready_len;
}

// O(1) push to group's ready list; clamps an idle group's vruntime to
// max(vruntime, min_vruntime - default_quota_ns) so sleeping groups cannot hoard credit.
fn sched_enqueue(gid: u8, task_slot: u32) {
    let idx = gid as i64;
    if idx < 0 || idx >= MAX_SCHED_GROUPS { return; }
    let g .= sched_groups[idx];
    if !g.active { return; }

    if g.ready_len == 0 {
        let floor: u64 = if sched_min_vruntime > sched_default_quota_ns {
            sched_min_vruntime - sched_default_quota_ns
        } else {
            0
        };
        if g.vruntime < floor {
            g.vruntime = floor;
        }
    }

    let node .= ready_nodes.alloc_with() { ReadyNode { task_slot: task_slot, next: null } };
    let prev .= g.tail;
    if prev != null {
        prev.next .= node;
    } else {
        g.head .= node;
    }
    g.tail .= node;
    g.ready_len += 1;
    sched_total_ready += 1;
}

// Selects the runnable group with lowest vruntime, pops its FIFO head task slot,
// and returns (task_slot, gid, ok).
checkfree fn sched_pick() -> u32, u8, bool {
    if sched_total_ready == 0 {
        return 0, 255, false;
    }

    var found = false;
    var best_idx: i64 = 0;
    var best_vruntime: u64 = 0;

    for i in 0..MAX_SCHED_GROUPS {
        let g .= sched_groups[i];
        if g.active && g.ready_len > 0 {
            if !found || g.vruntime < best_vruntime {
                found = true;
                best_idx = i;
                best_vruntime = g.vruntime;
            }
        }
    }

    if !found || best_idx < 0 || best_idx >= MAX_SCHED_GROUPS {
        return 0, 255, false;
    }

    if best_vruntime > sched_min_vruntime {
        sched_min_vruntime = best_vruntime;
    }

    let bg .= sched_groups[best_idx];
    let head .= bg.head;
    if head == null {
        return 0, 255, false;
    }

    let slot = head.task_slot;
    let nxt .= head.next;
    bg.head .= nxt;
    if nxt == null {
        bg.tail .= null;
    }
    bg.ready_len -= 1;
    sched_total_ready -= 1;
    ready_nodes.free_ref(head);
    return slot, best_idx as u8, true;
}

// Charges real runtime and CFS-weighted virtual runtime (elapsed_ns * 1024 / shares),
// advancing min_vruntime across runnable groups.
checkfree fn sched_charge(gid: u8, elapsed_ns: u64) {
    let idx = gid as i64;
    if idx < 0 || idx >= MAX_SCHED_GROUPS { return; }
    let g .= sched_groups[idx];
    if !g.active { return; }

    g.run_ns += elapsed_ns;
    let shares: u64 = if g.shares == 0 { 1 } else { g.shares };
    g.vruntime += (elapsed_ns * 1024) / shares;

    var cur_min = g.vruntime;
    for i in 0..MAX_SCHED_GROUPS {
        let og .= sched_groups[i];
        if og.active && og.ready_len > 0 && og.vruntime < cur_min {
            cur_min = og.vruntime;
        }
    }
    if cur_min > sched_min_vruntime {
        sched_min_vruntime = cur_min;
    }
}

// Effective task quota: min(default_quota_ns, runnable Latency.Matters budgets).
checkfree fn sched_effective_quota_ns() -> u64 {
    var quota = sched_default_quota_ns;
    for i in 0..MAX_SCHED_GROUPS {
        let g .= sched_groups[i];
        if g.active && g.ready_len > 0 {
            match g.latency {
                NotImportant => {},
                Matters m => {
                    let budget_ns = (m.budget_us as u64) * 1000;
                    if budget_ns < quota {
                        quota = budget_ns;
                    }
                },
            }
        }
    }
    return quota;
}

checkfree fn sched_has_ready() -> bool {
    return sched_total_ready > 0;
}

checkfree fn sched_begin_turn(now_ns: u64) {
    sched_turn_deadline_ns = now_ns + sched_effective_quota_ns();
}

// Zero-syscall preemption check: 1 atomic load on latency_ring CQ OR turn deadline reached.
fn need_preempt(ring: u64, now_ns: u64) -> bool {
    if ring != 0 && ring_has_cqes(ring, RING_LATENCY) {
        return true;
    }
    return now_ns >= sched_turn_deadline_ns;
}

// ---- Seastar memory_reclaimer watermark helpers ----
checkfree fn watermark_pressure(used: u32, cap: u32) -> u8 {
    if cap == 0 { return PRESSURE_NORMAL; }
    let pct_num = (used as u64) * 100;
    let cap64 = cap as u64;
    if pct_num >= cap64 * 95 { return PRESSURE_CRITICAL; }
    if pct_num >= cap64 * 85 { return PRESSURE_HIGH; }
    return PRESSURE_NORMAL;
}

checkfree fn reclaim_pressure_counts(tx_small_used: u32, tx_small_cap: u32,
                                     tx_large_used: u32, tx_large_cap: u32,
                                     dma_used: u32, dma_cap: u32) -> u8 {
    var p = watermark_pressure(tx_small_used, tx_small_cap);
    let p_large = watermark_pressure(tx_large_used, tx_large_cap);
    if p_large > p { p = p_large; }
    let p_dma = watermark_pressure(dma_used, dma_cap);
    if p_dma > p { p = p_dma; }
    return p;
}

// Returns 0=normal (<85%), 1=high (>=85%), 2=critical (>=95%) across shard slabs.
fn reclaim_pressure(ring: u64, tx_small_cap: u32, tx_large_cap: u32, dma_cap: u32) -> u8 {
    if ring == 0 { return PRESSURE_NORMAL; }
    let s_used = if tx_small_cap > 0 { tx_small_in_use(ring) } else { 0 as u32 };
    let l_used = if tx_large_cap > 0 { tx_large_in_use(ring) } else { 0 as u32 };
    let d_used = if dma_cap > 0 { dma_in_use(ring) } else { 0 as u32 };
    return reclaim_pressure_counts(s_used, tx_small_cap, l_used, tx_large_cap, d_used, dma_cap);
}
