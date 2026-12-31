// Cooperative per-shard concurrency primitives: Gate, Semaphore, and Chan.
// Zero locks, zero heap allocations on hot paths, 4-byte base-relative waiter lists.
namespace seagull;
import std;
import slot_pool;
import types;

// Shared waiter node pool for Gate, Semaphore, and Chan.
struct Waiter {
    task_slot: u32,
    gen:       u32,
    units:     u32,
    next:      Waiter&<u32 in sync_waiters.items>?,
}

var sync_waiters: slot_pool<Waiter> = slot_pool<Waiter> { .. };

// ---- Gate (Seastar graceful teardown) ----
struct Gate {
    active:  u32,
    closing: bool,
    closer:  Waiter&<u32 in sync_waiters.items>?,
}

var sync_gates: slot_pool<Gate> = slot_pool<Gate> { .. };

fn gate_create() -> u32 {
    let idx = sync_gates.alloc_index(Gate {
        active:  0,
        closing: false,
        closer:  null,
    });
    return idx as u32;
}

checkfree fn gate_enter(gid: u32) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.items.len { return false; }
    let g .= sync_gates.items[idx];
    if g.closing { return false; }
    g.active += 1;
    return true;
}

// Decrements active holders. Returns true when closing && active == 0 and a
// registered closer waiter should be woken (populated in out_wake_slot/out_wake_gen).
checkfree fn gate_leave(gid: u32, out_wake_slot: u32&, out_wake_gen: u32&) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.items.len { return false; }
    let g .= sync_gates.items[idx];
    if g.active > 0 {
        g.active -= 1;
    }
    if g.closing && g.active == 0 {
        let w .= g.closer;
        if w != null {
            out_wake_slot = w.task_slot;
            out_wake_gen = w.gen;
            g.closer .= null;
            sync_waiters.free_ref(w);
            return true;
        }
    }
    return false;
}

// Marks the gate closing. Returns true if already drained (active == 0);
// otherwise registers the closer waiter and returns false so the caller suspends.
fn gate_begin_close(gid: u32, task_slot: u32, gen: u32) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.items.len { return true; }
    let g .= sync_gates.items[idx];
    g.closing = true;
    if g.active == 0 {
        return true;
    }
    let old .= g.closer;
    if old != null {
        g.closer .= null;
        sync_waiters.free_ref(old);
    }
    let w .= sync_waiters.alloc_with() {
        Waiter { task_slot: task_slot, gen: gen, units: 0, next: null }
    };
    g.closer .= w;
    return false;
}

checkfree fn gate_is_closed(gid: u32) -> bool {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.items.len { return true; }
    return sync_gates.items[idx].closing;
}

checkfree fn gate_active(gid: u32) -> u32 {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.items.len { return 0; }
    return sync_gates.items[idx].active;
}

coro fn gate_close(gid: u32) -> bool resume Event {
    let idx = gid as i64;
    if idx < 0 || idx >= sync_gates.items.len { return false; }
    {
        let g .= sync_gates.items[idx];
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
    head:   Waiter&<u32 in sync_waiters.items>?,
    tail:   Waiter&<u32 in sync_waiters.items>?,
}

var sync_sems: slot_pool<Sem> = slot_pool<Sem> { .. };

fn sem_create(initial_units: u32) -> u32 {
    let idx = sync_sems.alloc_index(Sem {
        units:  initial_units,
        closed: false,
        head:   null,
        tail:   null,
    });
    return idx as u32;
}

// Strict FIFO: only succeeds immediately when no earlier waiter is queued.
checkfree fn sem_try_acquire(sid: u32, units: u32) -> bool {
    let idx = sid as i64;
    if idx < 0 || idx >= sync_sems.items.len { return false; }
    let s .= sync_sems.items[idx];
    if s.closed { return false; }
    if s.head != null { return false; }
    if s.units < units { return false; }
    s.units -= units;
    return true;
}

fn sem_enqueue_waiter(sid: u32, units: u32, task_slot: u32, gen: u32) {
    let idx = sid as i64;
    if idx < 0 || idx >= sync_sems.items.len { return; }
    let s .= sync_sems.items[idx];
    let w .= sync_waiters.alloc_with() {
        Waiter { task_slot: task_slot, gen: gen, units: units, next: null }
    };
    let prev .= s.tail;
    if prev != null {
        prev.next .= w;
    } else {
        s.head .= w;
    }
    s.tail .= w;
}

// Adds units and pops FIFO waiters whose unit requirements can now be satisfied.
// Returns the number of woken waiters appended to out_slots/out_gens.
checkfree fn sem_release(sid: u32, units: u32, out_slots: u32[>..]&, out_gens: u32[>..]&) -> u32 {
    let idx = sid as i64;
    if idx < 0 || idx >= sync_sems.items.len { return 0; }
    let s .= sync_sems.items[idx];
    s.units += units;

    var woken: u32 = 0;
    loop {
        let w .= s.head;
        if w == null { break; }
        if s.units < w.units { break; }
        s.units -= w.units;
        out_slots.push(w.task_slot);
        out_gens.push(w.gen);
        let nxt .= w.next;
        s.head .= nxt;
        if nxt == null {
            s.tail .= null;
        }
        sync_waiters.free_ref(w);
        woken += 1;
    }
    return woken;
}

checkfree fn sem_available(sid: u32) -> u32 {
    let idx = sid as i64;
    if idx < 0 || idx >= sync_sems.items.len { return 0; }
    return sync_sems.items[idx].units;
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
    rx_head: Waiter&<u32 in sync_waiters.items>?,
    rx_tail: Waiter&<u32 in sync_waiters.items>?,
}

var sync_chans: slot_pool<Chan> = slot_pool<Chan> { .. };

fn chan_create() -> u32 {
    let idx = sync_chans.alloc_index(Chan {
        items:   [0; 64],
        head:    0,
        tail:    0,
        len:     0,
        closed:  false,
        rx_head: null,
        rx_tail: null,
    });
    return idx as u32;
}

checkfree fn chan_try_send(cid: u32, val: u64, out_slots: u32[>..]&, out_gens: u32[>..]&) -> bool {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.items.len { return false; }
    let c .= sync_chans.items[idx];
    if c.closed || c.len >= CHAN_CAP { return false; }

    let pos = (c.tail & 63) as i64;
    c.items[pos] = val;
    c.tail = (c.tail + 1) & 63;
    c.len += 1;

    let w .= c.rx_head;
    if w != null {
        out_slots.push(w.task_slot);
        out_gens.push(w.gen);
        let nxt .= w.next;
        c.rx_head .= nxt;
        if nxt == null {
            c.rx_tail .= null;
        }
        sync_waiters.free_ref(w);
    }
    return true;
}

checkfree fn chan_try_recv(cid: u32) -> u64, bool {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.items.len { return 0, false; }
    let c .= sync_chans.items[idx];
    if c.len == 0 { return 0, false; }

    let pos = (c.head & 63) as i64;
    let val = c.items[pos];
    c.head = (c.head + 1) & 63;
    c.len -= 1;
    return val, true;
}

fn chan_enqueue_rx(cid: u32, task_slot: u32, gen: u32) {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.items.len { return; }
    let c .= sync_chans.items[idx];
    let w .= sync_waiters.alloc_with() {
        Waiter { task_slot: task_slot, gen: gen, units: 0, next: null }
    };
    let prev .= c.rx_tail;
    if prev != null {
        prev.next .= w;
    } else {
        c.rx_head .= w;
    }
    c.rx_tail .= w;
}

checkfree fn chan_close(cid: u32, out_slots: u32[>..]&, out_gens: u32[>..]&) {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.items.len { return; }
    let c .= sync_chans.items[idx];
    c.closed = true;

    loop {
        let w .= c.rx_head;
        if w == null { break; }
        out_slots.push(w.task_slot);
        out_gens.push(w.gen);
        let nxt .= w.next;
        c.rx_head .= nxt;
        if nxt == null {
            c.rx_tail .= null;
        }
        sync_waiters.free_ref(w);
    }
}

checkfree fn chan_is_closed(cid: u32) -> bool {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.items.len { return true; }
    return sync_chans.items[idx].closed;
}

checkfree fn chan_len(cid: u32) -> u32 {
    let idx = cid as i64;
    if idx < 0 || idx >= sync_chans.items.len { return 0; }
    return sync_chans.items[idx].len;
}
