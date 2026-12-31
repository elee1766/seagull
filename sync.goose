// Cooperative per-shard concurrency primitives: Gate, Semaphore, and Chan.
// Zero locks, flat u32-indexed waiter lists (100% thread_fn-safe).
namespace seagull;
import std;
import types;

const WAITER_NONE: u32 = 0xFFFFFFFF;

struct Waiter {
    task_slot: u32,
    gen:       u32,
    units:     u32,
    next:      u32,
}

var sync_waiters:     Waiter[>..] = [];
var sync_waiter_free: u32[>..]    = [];

fn waiter_alloc(task_slot: u32, gen: u32, units: u32) -> u32 {
    if sync_waiter_free.len > 0 {
        let wid = sync_waiter_free.pop();
        sync_waiters[wid] = Waiter {
            task_slot: task_slot,
            gen:       gen,
            units:     units,
            next:      WAITER_NONE,
        };
        return wid;
    }
    let wid = sync_waiters.len as u32;
    sync_waiters.push(Waiter {
        task_slot: task_slot,
        gen:       gen,
        units:     units,
        next:      WAITER_NONE,
    });
    return wid;
}

fn waiter_free(wid: u32) {
    if wid != WAITER_NONE && wid < sync_waiters.len {
        sync_waiter_free.push(wid);
    }
}

// ---- Gate (Seastar graceful teardown) ----
struct Gate {
    active:  u32,
    closing: bool,
    closer:  u32,
}

var sync_gates: Gate[>..] = [];

fn gate_create() -> u32 {
    let idx = sync_gates.len as u32;
    sync_gates.push(Gate {
        active:  0,
        closing: false,
        closer:  WAITER_NONE,
    });
    return idx;
}

checkfree fn gate_enter(gid: u32) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.len { return false; }
    let g .= sync_gates[idx];
    if g.closing { return false; }
    g.active += 1;
    return true;
}

fn gate_leave(gid: u32, out_wake_slot: u32&, out_wake_gen: u32&) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.len { return false; }
    let g .= sync_gates[idx];
    if g.active > 0 {
        g.active -= 1;
    }
    if g.closing && g.active == 0 {
        let w = g.closer;
        if w != WAITER_NONE {
            out_wake_slot = sync_waiters[w].task_slot;
            out_wake_gen = sync_waiters[w].gen;
            g.closer = WAITER_NONE;
            waiter_free(w);
            return true;
        }
    }
    return false;
}

fn gate_begin_close(gid: u32, task_slot: u32, gen: u32) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.len { return true; }
    let g .= sync_gates[idx];
    g.closing = true;
    if g.active == 0 {
        return true;
    }
    let old = g.closer;
    if old != WAITER_NONE {
        g.closer = WAITER_NONE;
        waiter_free(old);
    }
    g.closer = waiter_alloc(task_slot, gen, 0);
    return false;
}

checkfree fn gate_is_closed(gid: u32) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.len { return true; }
    return sync_gates[idx].closing;
}

checkfree fn gate_active(gid: u32) -> u32 {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.len { return 0; }
    return sync_gates[idx].active;
}

coro fn gate_close(gid: u32) -> bool resume Event {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.len { return false; }
    {
        let g .= sync_gates[idx];
        g.closing = true;
        if g.active == 0 {
            return true;
        }
    }
    return match yield (Wait.WaitGate { gate_id: gid }) as (Acquired, Cancel) {
        Acquired => true,
        Cancel   => false,
    };
}

// ---- Semaphore (cooperative backpressure & FIFO wakeups) ----
struct Sem {
    units:  u32,
    closed: bool,
    head:   u32,
    tail:   u32,
}

var sync_sems: Sem[>..] = [];

fn sem_create(initial_units: u32) -> u32 {
    let idx = sync_sems.len as u32;
    sync_sems.push(Sem {
        units:  initial_units,
        closed: false,
        head:   WAITER_NONE,
        tail:   WAITER_NONE,
    });
    return idx;
}

checkfree fn sem_try_acquire(sid: u32, units: u32) -> bool {
    let idx = sid as i64;
    if idx < 0 || idx >= sync_sems.len { return false; }
    let s .= sync_sems[idx];
    if s.closed { return false; }
    if s.head != WAITER_NONE { return false; }
    if s.units < units { return false; }
    s.units -= units;
    return true;
}

fn sem_enqueue_waiter(sid: u32, units: u32, task_slot: u32, gen: u32) {
    let idx = sid as i64;
    if idx < 0 || idx >= sync_sems.len { return; }
    let wid = waiter_alloc(task_slot, gen, units);
    let s .= sync_sems[idx];
    let prev = s.tail;
    if prev != WAITER_NONE {
        sync_waiters[prev].next = wid;
    } else {
        s.head = wid;
    }
    s.tail = wid;
}

fn sem_release(sid: u32, units: u32, out_slots: u32[>..]&, out_gens: u32[>..]&) -> u32 {
    let idx = sid as i64;
    if idx < 0 || idx >= sync_sems.len { return 0; }
    let s .= sync_sems[idx];
    s.units += units;

    var woken: u32 = 0;
    loop {
        let w = s.head;
        if w == WAITER_NONE { break; }
        if s.units < sync_waiters[w].units { break; }
        s.units -= sync_waiters[w].units;
        out_slots.push(sync_waiters[w].task_slot);
        out_gens.push(sync_waiters[w].gen);
        let nxt = sync_waiters[w].next;
        s.head = nxt;
        if nxt == WAITER_NONE {
            s.tail = WAITER_NONE;
        }
        waiter_free(w);
        woken += 1;
    }
    return woken;
}

checkfree fn sem_available(sid: u32) -> u32 {
    let idx = sid as i64;
    if idx < 0 || idx >= sync_sems.len { return 0; }
    return sync_sems[idx].units;
}

coro fn sem_acquire(sid: u32, units: u32, timeout_ms: u32) -> bool resume Event {
    if sem_try_acquire(sid, units) {
        return true;
    }
    return match yield (Wait.WaitSem { sem_id: sid, units: units, timeout_ms: timeout_ms }) as (Acquired, TimedOut, Closed, Cancel) {
        Acquired => true,
        TimedOut => false,
        Closed   => false,
        Cancel   => false,
    };
}

// ---- Chan (intra-shard fixed-ring u64 channel) ----
const CHAN_CAP: u32 = 64;

struct Chan {
    items:   u64[64],
    head:    u32,
    tail:    u32,
    len:     u32,
    closed:  bool,
    rx_head: u32,
    rx_tail: u32,
}

var sync_chans: Chan[>..] = [];

fn chan_create() -> u32 {
    let idx = sync_chans.len as u32;
    sync_chans.push(Chan {
        items:   [0; 64],
        head:    0,
        tail:    0,
        len:     0,
        closed:  false,
        rx_head: WAITER_NONE,
        rx_tail: WAITER_NONE,
    });
    return idx;
}

fn chan_try_send(cid: u32, val: u64, out_slots: u32[>..]&, out_gens: u32[>..]&) -> bool {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.len { return false; }
    let c .= sync_chans[idx];
    if c.closed || c.len >= CHAN_CAP { return false; }

    let pos = (c.tail & 63) as i64;
    c.items[pos] = val;
    c.tail = (c.tail + 1) & 63;
    c.len += 1;

    let w = c.rx_head;
    if w != WAITER_NONE {
        out_slots.push(sync_waiters[w].task_slot);
        out_gens.push(sync_waiters[w].gen);
        let nxt = sync_waiters[w].next;
        c.rx_head = nxt;
        if nxt == WAITER_NONE {
            c.rx_tail = WAITER_NONE;
        }
        waiter_free(w);
    }
    return true;
}

checkfree fn chan_try_recv(cid: u32) -> u64, bool {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.len { return 0, false; }
    let c .= sync_chans[idx];
    if c.len == 0 { return 0, false; }

    let pos = (c.head & 63) as i64;
    let val = c.items[pos];
    c.head = (c.head + 1) & 63;
    c.len -= 1;
    return val, true;
}

fn chan_enqueue_rx(cid: u32, task_slot: u32, gen: u32) {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.len { return; }
    let wid = waiter_alloc(task_slot, gen, 0);
    let c .= sync_chans[idx];
    let prev = c.rx_tail;
    if prev != WAITER_NONE {
        sync_waiters[prev].next = wid;
    } else {
        c.rx_head = wid;
    }
    c.rx_tail = wid;
}

fn chan_close(cid: u32, out_slots: u32[>..]&, out_gens: u32[>..]&) {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.len { return; }
    let c .= sync_chans[idx];
    c.closed = true;

    loop {
        let w = c.rx_head;
        if w == WAITER_NONE { break; }
        out_slots.push(sync_waiters[w].task_slot);
        out_gens.push(sync_waiters[w].gen);
        let nxt = sync_waiters[w].next;
        c.rx_head = nxt;
        if nxt == WAITER_NONE {
            c.rx_tail = WAITER_NONE;
        }
        waiter_free(w);
    }
}

checkfree fn chan_is_closed(cid: u32) -> bool {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.len { return true; }
    return sync_chans[idx].closed;
}

checkfree fn chan_len(cid: u32) -> u32 {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.len { return 0; }
    return sync_chans[idx].len;
}
