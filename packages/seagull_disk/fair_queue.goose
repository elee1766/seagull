// Seastar/Glommio dual-cost (IOPS + bandwidth, read vs write weight) userspace
// disk I/O fair_queue scheduler.
// Uses 4-byte base-relative slot_pool links and checkfree hot dispatch paths.
namespace seagull_disk;
import std;
import slot_pool;

const IO_CLASS_HOT_READ: u8 = 0;
const IO_CLASS_FLUSH:    u8 = 1;
const IO_CLASS_COMPACT:  u8 = 2;

const FQ_NUM_CLASSES: i64 = 3;
// LCM-friendly scale factor so shares 1000 / 300 / 100 divide without rounding loss.
const FQ_SHARE_SCALE: u64 = 60000;

struct DiskQueueCfg {
    max_in_flight_ops:  u32 = 64,
    max_in_flight_cost: u64 = 4096,
    base_iops_cost:     u64 = 8,
    read_page_cost:     u64 = 1,
    write_page_cost:    u64 = 3,
}

struct DiskReq {
    task_slot: u32,
    gen:       u32,
    cost:      u64,
    next:      DiskReq&<u32 in fq_reqs.items>?,
}

var fq_reqs: slot_pool<DiskReq> = slot_pool<DiskReq> { .. };

struct FairClass {
    shares:     u32,
    vtime:      u64,
    pending:    u32,
    dispatched: u64,
    head:       DiskReq&<u32 in fq_reqs.items>?,
    tail:       DiskReq&<u32 in fq_reqs.items>?,
}

var fq_cfg: DiskQueueCfg = DiskQueueCfg { .. };

var fq_classes: FairClass[3] = [
    FairClass { shares: 1000, vtime: 0, pending: 0, dispatched: 0, head: null, tail: null },
    FairClass { shares:  300, vtime: 0, pending: 0, dispatched: 0, head: null, tail: null },
    FairClass { shares:  100, vtime: 0, pending: 0, dispatched: 0, head: null, tail: null },
];

var fq_min_vtime:          u64 = 0;
var fq_in_flight_ops_val:  u32 = 0;
var fq_in_flight_cost_val: u64 = 0;
var fq_total_pending:      u32 = 0;

// Resets fair_queue state with the given configuration and default 1000 / 300 / 100 shares.
fn fq_init(cfg: DiskQueueCfg = DiskQueueCfg { .. }) {
    fq_cfg = cfg;
    fq_min_vtime = 0;
    fq_in_flight_ops_val = 0;
    fq_in_flight_cost_val = 0;
    fq_total_pending = 0;
    fq_reqs.recycle_all();

    fq_classes[0] = FairClass { shares: 1000, vtime: 0, pending: 0, dispatched: 0, head: null, tail: null };
    fq_classes[1] = FairClass { shares:  300, vtime: 0, pending: 0, dispatched: 0, head: null, tail: null };
    fq_classes[2] = FairClass { shares:  100, vtime: 0, pending: 0, dispatched: 0, head: null, tail: null };
}

checkfree fn fq_set_shares(io_class: u8, shares: u32) {
    let idx = io_class as i64;
    if idx < 0 || idx >= FQ_NUM_CLASSES { return; }
    fq_classes[idx].shares = if shares == 0 { 1 } else { shares };
}

// Dual-cost model: base IOPS cost + 4 KiB page bandwidth cost (writes weigh more than reads).
checkfree fn fq_cost(bytes: u32, is_write: bool) -> u64 {
    let pages: u64 = if bytes == 0 { 0 } else { ((bytes as u64) + 4095) >> 12 };
    let bw_weight: u64 = if is_write { fq_cfg.write_page_cost } else { fq_cfg.read_page_cost };
    return fq_cfg.base_iops_cost + pages * bw_weight;
}

// O(1) push into the class's FIFO queue; clamps idle class vtime to fq_min_vtime
// so sleeping background classes cannot hoard credit and starve hot reads.
fn fq_enqueue(io_class: u8, task_slot: u32, gen: u32, bytes: u32, is_write: bool) {
    var idx = io_class as i64;
    if idx < 0 || idx >= FQ_NUM_CLASSES {
        idx = IO_CLASS_COMPACT;
    }

    let cost = fq_cost(bytes, is_write);
    let cls .= fq_classes[idx];
    if cls.pending == 0 && cls.vtime < fq_min_vtime {
        cls.vtime = fq_min_vtime;
    }

    let node .= fq_reqs.alloc_with() {
        DiskReq { task_slot: task_slot, gen: gen, cost: cost, next: null }
    };
    let prev .= cls.tail;
    if prev != null {
        prev.next .= node;
    } else {
        cls.head .= node;
    }
    cls.tail .= node;
    cls.pending += 1;
    fq_total_pending += 1;
}

// True when at least one request is pending and both in-flight op & cost budgets have headroom.
checkfree fn fq_can_dispatch() -> bool {
    if fq_total_pending == 0 { return false; }
    if fq_in_flight_ops_val >= fq_cfg.max_in_flight_ops { return false; }
    if fq_in_flight_cost_val >= fq_cfg.max_in_flight_cost { return false; }
    return true;
}

// Picks the pending class with lowest virtual time, pops its FIFO head request,
// charges its weighted vtime, and returns (task_slot, gen, cost, ok).
checkfree fn fq_pick() -> u32, u32, u64, bool {
    if !fq_can_dispatch() {
        return 0, 0, 0, false;
    }

    var found = false;
    var best_idx: i64 = 0;
    var best_vtime: u64 = 0;

    for i in 0..FQ_NUM_CLASSES {
        let cls .= fq_classes[i];
        if cls.pending > 0 {
            if !found || cls.vtime < best_vtime {
                found = true;
                best_idx = i;
                best_vtime = cls.vtime;
            }
        }
    }

    if !found || best_idx < 0 || best_idx >= FQ_NUM_CLASSES {
        return 0, 0, 0, false;
    }

    if best_vtime > fq_min_vtime {
        fq_min_vtime = best_vtime;
    }

    let bg .= fq_classes[best_idx];
    let head .= bg.head;
    if head == null {
        return 0, 0, 0, false;
    }

    let slot = head.task_slot;
    let gen  = head.gen;
    let cost = head.cost;

    let nxt .= head.next;
    bg.head .= nxt;
    if nxt == null {
        bg.tail .= null;
    }
    bg.pending -= 1;
    bg.dispatched += 1;
    fq_total_pending -= 1;
    fq_reqs.free_ref(head);

    let shares: u64 = if bg.shares == 0 { 1 } else { bg.shares };
    var delta = (cost * FQ_SHARE_SCALE) / shares;
    if cost > 0 && delta == 0 {
        delta = 1;
    }
    bg.vtime += delta;

    // Advance global min_vtime floor to the minimum vtime across active/remaining classes.
    var cur_min = bg.vtime;
    for i in 0..FQ_NUM_CLASSES {
        let oc .= fq_classes[i];
        if oc.pending > 0 && oc.vtime < cur_min {
            cur_min = oc.vtime;
        }
    }
    if cur_min > fq_min_vtime {
        fq_min_vtime = cur_min;
    }

    fq_in_flight_ops_val += 1;
    fq_in_flight_cost_val += cost;
    return slot, gen, cost, true;
}

// Releases in-flight op & dual-cost tokens upon disk CQE completion.
checkfree fn fq_complete(cost: u64) {
    if fq_in_flight_ops_val > 0 {
        fq_in_flight_ops_val -= 1;
    }
    if fq_in_flight_cost_val >= cost {
        fq_in_flight_cost_val -= cost;
    } else {
        fq_in_flight_cost_val = 0;
    }
}

checkfree fn fq_in_flight_ops() -> u32 {
    return fq_in_flight_ops_val;
}

checkfree fn fq_in_flight_cost() -> u64 {
    return fq_in_flight_cost_val;
}

checkfree fn fq_pending_count() -> u32 {
    return fq_total_pending;
}

checkfree fn fq_class_pending(io_class: u8) -> u32 {
    let idx = io_class as i64;
    if idx < 0 || idx >= FQ_NUM_CLASSES { return 0; }
    return fq_classes[idx].pending;
}

checkfree fn fq_class_dispatched(io_class: u8) -> u64 {
    let idx = io_class as i64;
    if idx < 0 || idx >= FQ_NUM_CLASSES { return 0; }
    return fq_classes[idx].dispatched;
}

checkfree fn fq_class_vtime(io_class: u8) -> u64 {
    let idx = io_class as i64;
    if idx < 0 || idx >= FQ_NUM_CLASSES { return 0; }
    return fq_classes[idx].vtime;
}
