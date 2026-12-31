// Core single-shard reactor engine (Seastar + Glommio on Goose).
// Manages multi-ring io_uring reaping, linear Conn/buffer ownership,
// case-function Wait submission, TimerWheel timeouts, CFS SchedGroups,
// Gate/Semaphore/Chan wakeups, SMP draining, signalfd, and Stall Detector.
namespace seagull;
import std;
import slot_pool;
import slice_pool;
import types;
import uring;
import timer;
import sched;
import sync;
import smp;
import metrics;

const CQE_BATCH_CAP: i64 = 256;

// ---- Shard-local connection & residual framing pools ----
var rx_tail: slice_pool<u8> = slice_pool<u8> { .. };

struct Conn {
    fd:       i32,
    fixed:    bool,
    ring:     u64,
    rx_held:  linear RxBuf&<u32 in rx_handles.items>?,
    tx_held:  linear TxBuf&<u32 in tx_handles.items>?,
    residual: linear u8[:],
    peer:     Addr,
    user_tag: u64,
}

var conns: slot_pool<Conn> = slot_pool<Conn> { .. };

// ---- Shard-local per-task multishot RECVMSG FIFO queue ----
struct RxQueueNode {
    rx_id: u16,
    len:   u32,
    next:  RxQueueNode&<u32 in rx_queue.items>?,
}

var rx_queue: slot_pool<RxQueueNode> = slot_pool<RxQueueNode> { .. };

// ---- Shard-local task metadata table ----
struct TaskMeta {
    gen:             u32,
    live:            bool,
    group:           u8,
    op_ring:         u32,
    op_ud:           u64,
    recvmsg_armed:   bool,
    recvmsg_fd:      i32,
    recvmsg_fixed:   bool,
    recvmsg_ring:    u32,
    recvmsg_ud:      u64,
    waiting_recvmsg: bool,
    rx_head:         RxQueueNode&<u32 in rx_queue.items>?,
    rx_tail:         RxQueueNode&<u32 in rx_queue.items>?,
    pending_ev:      Event,
    has_ev:          bool,
    timer:           TimerEntry&<u32 in timers.items>?,
    conn:            linear Conn&<u32 in conns.items>?,
}

var task_meta: TaskMeta[>..] = [];
var task_free: u32[>..<]     = [];

// ---- Shard configuration & runtime state (automatically thread-local per thread_fn) ----
struct ReactorConfig {
    sq_entries:          u32        = 512,
    rx_count:            u32        = 256,
    rx_size:             u32        = 16384,
    tx_small_count:      u32        = 512,
    tx_small_size:       u32        = 4096,
    tx_large_count:      u32        = 64,
    tx_large_size:       u32        = 65536,
    dma_count:           u32        = 64,
    dma_size:            u32        = 65536,
    fixed_files_cap:     u32        = 4096,
    enable_latency_ring: bool       = true,
    enable_poll_ring:    bool       = false,
    task_quota_us:       u32        = 500,
    policy:              PollPolicy = PollPolicy.Sleep,
    shard_id:            u32        = 0,
    num_shards:          u32        = 1,
    smp_mesh:            u64            = 0,
    stall_detector:      u64            = 0,
    signal_fd:           i32            = -1,
    backend:             ReactorBackend = ReactorBackend.Auto,
}

struct ReactorState {
    ring:                u64        = 0,
    mesh:                u64        = 0,
    stall:               u64        = 0,
    shard_id:            u32        = 0,
    num_shards:          u32        = 1,
    now_ns:              u64        = 0,
    idle_since_ns:       u64        = 0,
    tx_small_cap:        u32        = 0,
    tx_large_cap:        u32        = 0,
    dma_cap:             u32        = 0,
    enable_latency_ring: bool       = false,
    enable_poll_ring:    bool       = false,
    latency_poll_armed:  bool       = false,
    wake_poll_armed:     bool       = false,
    signal_poll_armed:   bool       = false,
    signal_fd:           i32        = -1,
    stop_requested:      bool       = false,
    reclaim_level:       u8         = 0,
    policy:              PollPolicy = PollPolicy.Sleep,
}

var reactor: ReactorState = ReactorState { .. };

// ---- Connection linear helpers ----
fn conn_alloc(fd: i32, fixed: bool, peer: Addr) -> linear Conn& {
    shard_metrics.conns_accepted += 1;
    shard_metrics.conns_active += 1;
    return conns.take(Conn {
        fd: fd,
        fixed: fixed,
        ring: reactor.ring,
        rx_held: null,
        tx_held: null,
        residual: rx_tail.take_slice(0),
        peer: peer,
        user_tag: 0,
    });
}

fn conn_park_rx(c: Conn&, h: linear RxBuf&) {
    let prev = replace(c.rx_held, h);
    if prev { rx_buf_release(c.ring, prev); }
}

fn conn_take_rx(c: Conn&) -> linear RxBuf? {
    return take(c.rx_held);
}

fn conn_clear_rx(c: Conn&) {
    let prev = take(c.rx_held);
    if prev { rx_buf_release(c.ring, prev); }
}

fn conn_park_tx(c: Conn&, h: linear TxBuf&) {
    let prev = replace(c.tx_held, h);
    if prev { tx_buf_release(c.ring, prev); }
}

fn conn_take_tx(c: Conn&) -> linear TxBuf? {
    return take(c.tx_held);
}

fn conn_clear_tx(c: Conn&) {
    let prev = take(c.tx_held);
    if prev { tx_buf_release(c.ring, prev); }
}

fn conn_set_residual(c: Conn&, data: const u8[:]) {
    let next = if data.len > 0 { rx_tail.take_copy(data) } else { rx_tail.take_slice(0) };
    let prev = replace(c.residual, next);
    rx_tail.release(prev);
}

fn conn_clear_residual(c: Conn&) {
    let prev = replace(c.residual, rx_tail.take_slice(0));
    rx_tail.release(prev);
}

fn conn_release(c: linear Conn&) {
    let fd = c.fd;
    let fixed = c.fixed;
    let ring = c.ring;
    conns.release(c) {
        let r = take(it.rx_held);
        if r { rx_buf_release(ring, r); }
        let t = take(it.tx_held);
        if t { tx_buf_release(ring, t); }
        let res = take(it.residual);
        rx_tail.release(res);
    }
    if fd >= 0 && ring != 0 {
        let _ = submit_close(ring, RING_MAIN, fd, fixed, pack_ud(0, OP_CLOSE, 0));
        if fixed { file_release_slot(ring, fd as u32); }
    }
    if shard_metrics.conns_active > 0 { shard_metrics.conns_active -= 1; }
    shard_metrics.conns_closed += 1;
}

// ---- Reactor lifecycle ----
fn reactor_init(cfg: ReactorConfig) -> bool {
    let r = ring_create_backend(
        backend_to_u32(cfg.backend),
        cfg.sq_entries,
        cfg.rx_count, cfg.rx_size,
        cfg.tx_small_count, cfg.tx_small_size,
        cfg.tx_large_count, cfg.tx_large_size,
        cfg.dma_count, cfg.dma_size,
        cfg.fixed_files_cap,
        cfg.enable_latency_ring,
        cfg.enable_poll_ring,
    );
    if r == 0 { return false; }

    let t0 = now_ns();
    timer_init(t0);
    sched_init(cfg.task_quota_us);
    metrics_reset();
    rx_queue.recycle_all();

    reactor = ReactorState {
        ring: r,
        mesh: cfg.smp_mesh,
        stall: cfg.stall_detector,
        shard_id: cfg.shard_id,
        num_shards: cfg.num_shards,
        now_ns: t0,
        idle_since_ns: 0,
        tx_small_cap: cfg.tx_small_count,
        tx_large_cap: cfg.tx_large_count,
        dma_cap: cfg.dma_count,
        enable_latency_ring: cfg.enable_latency_ring,
        enable_poll_ring: cfg.enable_poll_ring,
        latency_poll_armed: false,
        wake_poll_armed: false,
        signal_poll_armed: false,
        signal_fd: cfg.signal_fd,
        stop_requested: false,
        reclaim_level: 0,
        policy: cfg.policy,
    };

    if cfg.smp_mesh != 0 {
        let efd = smp_eventfd(cfg.smp_mesh, cfg.shard_id);
        if efd >= 0 {
            let _ = submit_poll_add(r, RING_MAIN, efd, POLLIN, false, pack_ud(0, OP_WAKE, 0));
            reactor.wake_poll_armed = true;
        }
    }
    if cfg.signal_fd >= 0 {
        let _ = submit_poll_add(r, RING_MAIN, cfg.signal_fd, POLLIN, false, pack_ud(0, OP_SIGNAL, 0));
        reactor.signal_poll_armed = true;
    }
    return true;
}

fn task_rx_q_push(tm: TaskMeta&, rx_id: u16, len: u32) {
    let node .= rx_queue.alloc_with() { RxQueueNode { rx_id: rx_id, len: len, next: null } };
    let prev .= tm.rx_tail;
    if prev != null {
        prev.next .= node;
    } else {
        tm.rx_head .= node;
    }
    tm.rx_tail .= node;
}

fn task_rx_q_pop(tm: TaskMeta&) -> u16, u32, bool {
    let head .= tm.rx_head;
    if head == null {
        return 0, 0, false;
    }
    let rx_id = head.rx_id;
    let len = head.len;
    let nxt .= head.next;
    tm.rx_head .= nxt;
    if nxt == null {
        tm.rx_tail .= null;
    }
    rx_queue.free_ref(head);
    return rx_id, len, true;
}

fn task_cancel_recvmsg(tm: TaskMeta&) {
    tm.waiting_recvmsg = false;
    if tm.recvmsg_armed && reactor.ring != 0 {
        let _ = submit_cancel(reactor.ring, tm.recvmsg_ring, tm.recvmsg_ud, pack_ud(0, OP_CANCEL, 0));
    }
    tm.recvmsg_armed = false;
    tm.recvmsg_fd = -1;
    tm.recvmsg_fixed = false;
    tm.recvmsg_ring = RING_MAIN;
    tm.recvmsg_ud = 0;
    loop {
        let rx_id, _, ok = task_rx_q_pop(tm);
        guard ok else { break; }
        if reactor.ring != 0 {
            rx_recycle(reactor.ring, rx_id);
            shard_metrics.rx_recycled += 1;
        }
    }
}

fn reactor_shutdown() {
    for &tm in task_meta {
        if tm.live {
            let t = tm.timer;
            if t {
                timer_cancel(t);
                tm.timer .= null;
            }
            task_cancel_recvmsg(tm);
            let c = take(tm.conn);
            if c { conn_release(c); }
            tm.live = false;
            tm.gen += 1;
        }
    }
    rx_queue.recycle_all();
    if reactor.ring != 0 {
        let _ = ring_submit(reactor.ring, RING_MAIN);
        ring_destroy(reactor.ring);
        reactor.ring = 0;
    }
}

fn reactor_request_stop() {
    reactor.stop_requested = true;
}

fn reactor_should_stop() -> bool {
    return reactor.stop_requested;
}

fn reactor_backend() -> ReactorBackend {
    if reactor.ring == 0 { return ReactorBackend.Auto; }
    return u32_to_backend(ring_backend(reactor.ring));
}

// ---- Task slot lifecycle ----
fn task_alloc(group: u8) -> u32 {
    var slot: u32 = 0;
    if task_free.len > 0 {
        slot = task_free.pop();
        let tm .= task_meta[slot];
        tm.live = true;
        tm.group = group;
        tm.op_ring = RING_MAIN;
        tm.op_ud = 0;
        tm.recvmsg_armed = false;
        tm.recvmsg_fd = -1;
        tm.recvmsg_fixed = false;
        tm.recvmsg_ring = RING_MAIN;
        tm.recvmsg_ud = 0;
        tm.waiting_recvmsg = false;
        tm.rx_head .= null;
        tm.rx_tail .= null;
        tm.pending_ev = Event.Started;
        tm.has_ev = false;
        tm.timer .= null;
    } else {
        slot = task_meta.len as u32;
        task_meta.push(TaskMeta {
            gen: 1,
            live: true,
            group: group,
            op_ring: RING_MAIN,
            op_ud: 0,
            recvmsg_armed: false,
            recvmsg_fd: -1,
            recvmsg_fixed: false,
            recvmsg_ring: RING_MAIN,
            recvmsg_ud: 0,
            waiting_recvmsg: false,
            rx_head: null,
            rx_tail: null,
            pending_ev: Event.Started,
            has_ev: false,
            timer: null,
            conn: null,
        });
    }
    return slot;
}

fn task_attach_conn(slot: u32, c: linear Conn&) {
    let tm .= task_meta[slot];
    let prev = replace(tm.conn, c);
    if prev { conn_release(prev); }
}

fn task_release(slot: u32) {
    guard slot < task_meta.len else { return; }
    let tm .= task_meta[slot];
    guard tm.live else { return; }
    let t = tm.timer;
    if t {
        timer_cancel(t);
        tm.timer .= null;
    }
    if tm.op_ud != 0 && reactor.ring != 0 {
        let _ = submit_cancel(reactor.ring, tm.op_ring, tm.op_ud, pack_ud(0, OP_CANCEL, 0));
        tm.op_ud = 0;
    }
    task_cancel_recvmsg(tm);
    let c = take(tm.conn);
    if c { conn_release(c); }
    tm.live = false;
    tm.has_ev = false;
    tm.gen += 1;
    task_free.push(slot);
}

fn task_wake(slot: u32, ev: Event) {
    guard slot < task_meta.len else { return; }
    let tm .= task_meta[slot];
    guard tm.live else { return; }
    let t = tm.timer;
    if t {
        timer_cancel(t);
        tm.timer .= null;
    }
    tm.op_ud = 0;
    tm.pending_ev = ev;
    tm.has_ev = true;
    sched_enqueue(tm.group, slot);
}

fn task_cancel(slot: u32, gen: u32) {
    guard slot < task_meta.len else { return; }
    let tm .= task_meta[slot];
    guard tm.live && tm.gen == gen else { return; }
    if tm.op_ud != 0 && reactor.ring != 0 {
        let _ = submit_cancel(reactor.ring, tm.op_ring, tm.op_ud, pack_ud(0, OP_CANCEL, 0));
        tm.op_ud = 0;
    }
    task_cancel_recvmsg(tm);
    task_wake(slot, Event.Cancel);
}

// ---- Target ring selection (routes Latency.Matters groups to latency_ring) ----
inline fn target_ring_for_group(group: u8) -> u32 {
    if reactor.enable_latency_ring && sched_group_uses_latency_ring(group) {
        return RING_LATENCY;
    }
    return RING_MAIN;
}

inline fn arm_task_timeout(slot: u32, timeout_ms: u32) {
    if timeout_ms == 0 { return; }
    let tm .= task_meta[slot];
    let prev = tm.timer;
    if prev { timer_cancel(prev); }
    tm.timer .= timer_arm(timeout_ms, slot, tm.gen);
}

// ---- Case functions for Wait dispatch (Goose spec §8.2) ----
fn on_wait(w: Wait.Recv, slot: u32) {
    let tm .= task_meta[slot];
    let tr = target_ring_for_group(tm.group);
    let ud = pack_ud(tm.gen, OP_RECV, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_recv(reactor.ring, tr, w.fd, w.fixed, false, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 1;
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.Send, slot: u32) {
    let tm .= task_meta[slot];
    let tr = target_ring_for_group(tm.group);
    let ud = pack_ud(tm.gen, OP_SEND, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_send(reactor.ring, tr, w.fd, w.fixed, w.tx_id, w.offset, w.len, w.flags, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 1;
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.SendIov, slot: u32) {
    let tm .= task_meta[slot];
    let tr = target_ring_for_group(tm.group);
    let ud = pack_ud(tm.gen, OP_SEND_IOV, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_send_iov(reactor.ring, tr, w.fd, w.fixed, w.tx_id, w.flags, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 1;
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.Splice, slot: u32) {
    let tm .= task_meta[slot];
    let tr = RING_MAIN;
    let mid_ud = pack_ud(tm.gen, OP_SPLICE_MID, slot);
    let ud = pack_ud(tm.gen, OP_SPLICE_DONE, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_splice(reactor.ring, tr, w.file_fd, w.file_fixed, w.file_off, w.sock_fd, w.sock_fixed, w.len, mid_ud, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 2;
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.Connect, slot: u32) {
    let tm .= task_meta[slot];
    let tr = target_ring_for_group(tm.group);
    let ud = pack_ud(tm.gen, OP_CONNECT, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_connect(reactor.ring, tr, w.fd, w.fixed, w.addr, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 1;
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.RecvMsg, slot: u32) {
    let tm .= task_meta[slot];
    if tm.recvmsg_armed && (tm.recvmsg_fd != w.fd || tm.recvmsg_fixed != w.fixed) {
        task_cancel_recvmsg(tm);
        tm.gen += 1;
    }
    let q_rx_id, q_len, q_ok = task_rx_q_pop(tm);
    if q_ok {
        tm.waiting_recvmsg = false;
        task_wake(slot, Event.Received { rx_id: q_rx_id, len: q_len });
        return;
    }
    tm.waiting_recvmsg = true;
    tm.op_ud = 0;
    if !tm.recvmsg_armed {
        let tr = target_ring_for_group(tm.group);
        let ud = pack_ud(tm.gen, OP_RECVMSG, slot);
        let rc = submit_recvmsg(reactor.ring, tr, w.fd, w.fixed, true, ud);
        if rc < 0 {
            tm.waiting_recvmsg = false;
            task_wake(slot, Event.Err { code: -rc });
            return;
        }
        tm.recvmsg_armed = true;
        tm.recvmsg_fd = w.fd;
        tm.recvmsg_fixed = w.fixed;
        tm.recvmsg_ring = tr;
        tm.recvmsg_ud = ud;
        shard_metrics.sqes_submitted += 1;
    }
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.SendMsg, slot: u32) {
    let tm .= task_meta[slot];
    let tr = target_ring_for_group(tm.group);
    let ud = pack_ud(tm.gen, OP_SENDMSG, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_sendmsg(reactor.ring, tr, w.fd, w.fixed, w.tx_id, w.len, w.flags, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 1;
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.DiskRead, slot: u32) {
    let tm .= task_meta[slot];
    var tr = RING_MAIN;
    if w.io_class == 0 && reactor.enable_poll_ring { tr = RING_POLL; }
    else if w.io_class == 0 && reactor.enable_latency_ring { tr = RING_LATENCY; }
    let ud = pack_ud(tm.gen, OP_DISK_READ, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_disk_read(reactor.ring, tr, w.fd, w.fixed, w.dma_id, w.offset, w.len, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 1;
}

fn on_wait(w: Wait.DiskWrite, slot: u32) {
    let tm .= task_meta[slot];
    var tr = RING_MAIN;
    if w.io_class == 0 && reactor.enable_poll_ring { tr = RING_POLL; }
    let ud = pack_ud(tm.gen, OP_DISK_WRITE, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_disk_write(reactor.ring, tr, w.fd, w.fixed, w.dma_id, w.offset, w.len, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 1;
}

fn on_wait(w: Wait.DiskSync, slot: u32) {
    let tm .= task_meta[slot];
    let tr = RING_MAIN;
    let ud = pack_ud(tm.gen, OP_DISK_SYNC, slot);
    tm.op_ring = tr;
    tm.op_ud = ud;
    let rc = submit_fsync(reactor.ring, tr, w.fd, w.fixed, w.datasync, ud);
    if rc < 0 { task_wake(slot, Event.Err { code: -rc }); return; }
    shard_metrics.sqes_submitted += 1;
}

fn on_wait(w: Wait.Sleep, slot: u32) {
    let tm .= task_meta[slot];
    tm.op_ud = 0;
    let prev = tm.timer;
    if prev { timer_cancel(prev); }
    tm.timer .= timer_arm(w.ms, slot, tm.gen);
}

fn on_wait(w: Wait.WaitSem, slot: u32) {
    let tm .= task_meta[slot];
    tm.op_ud = 0;
    if sem_try_acquire(w.sem_id, w.units) {
        task_wake(slot, Event.Acquired);
        return;
    }
    sem_enqueue_waiter(w.sem_id, w.units, slot, tm.gen);
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.WaitGate, slot: u32) {
    let tm .= task_meta[slot];
    tm.op_ud = 0;
    if gate_begin_close(w.gate_id, slot, tm.gen) {
        task_wake(slot, Event.Acquired);
    }
}

fn on_wait(w: Wait.WaitChan, slot: u32) {
    let tm .= task_meta[slot];
    tm.op_ud = 0;
    if chan_is_closed(w.chan_id) && chan_len(w.chan_id) == 0 {
        task_wake(slot, Event.Closed);
        return;
    }
    if chan_len(w.chan_id) > 0 {
        task_wake(slot, Event.Acquired);
        return;
    }
    chan_enqueue_rx(w.chan_id, slot, tm.gen);
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.Yield, slot: u32) {
    let _ = w;
    task_wake(slot, Event.Acquired);
}

fn reactor_submit_wait(slot: u32, w: Wait) {
    on_wait(w, slot);
}

// ---- CQE -> Event translation ----
fn cqe_to_event(kind: u8, res: i32, flags: u32, bid: u16) -> Event {
    if res < 0 {
        let code = -res;
        // ECONNRESET(104), EPIPE(32), ESHUTDOWN(108) => Closed
        if code == 104 || code == 32 || code == 108 {
            return Event.Closed;
        }
        if code == 125 {
            // ECANCELED
            return Event.Cancel;
        }
        return Event.Err { code: code };
    }
    if kind == OP_RECV || kind == OP_RECVMSG {
        if (flags & CQE_F_BUFFER) != 0 {
            return Event.Received { rx_id: bid, len: res as u32 };
        }
        return Event.Received { rx_id: 0, len: res as u32 };
    }
    if kind == OP_SEND || kind == OP_SEND_IOV || kind == OP_SENDMSG || kind == OP_SPLICE_DONE {
        return Event.Sent { len: res as u32 };
    }
    if kind == OP_CONNECT {
        return Event.Connected;
    }
    if kind == OP_DISK_READ || kind == OP_DISK_WRITE || kind == OP_DISK_SYNC {
        return Event.DiskDone { len: res as u32 };
    }
    return Event.Acquired;
}

// ---- Reap CQEs from one ring and dispatch into ready queues ----
fn reactor_reap_ring<OnAccept>(target_ring: u32, ud_buf: u64[:], res_buf: i32[:], fl_buf: u32[:], bid_buf: u16[:]) -> i32 {
    let n = ring_reap(reactor.ring, target_ring, ud_buf, res_buf, fl_buf, bid_buf);
    if n <= 0 { return 0; }
    reactor_process_cqes(n, ud_buf, res_buf, fl_buf, bid_buf, OnAccept);
    return n;
}

fn reactor_process_cqes<OnAccept>(n: i32, ud_buf: u64[:], res_buf: i32[:], fl_buf: u32[:], bid_buf: u16[:]) {
    shard_metrics.cqes_reaped += n as u64;
    for i in n {
        let ud = ud_buf[i];
        let res = res_buf[i];
        let fl = fl_buf[i];
        let bid = bid_buf[i];
        let kind = ud_kind(ud);
        let gen = ud_gen(ud);
        let slot = ud_slot(ud);

        // Zero-copy send deferred notification or internal maintenance ops
        if (fl & CQE_F_NOTIF) != 0 || kind == OP_CLOSE || kind == OP_CANCEL || kind == OP_SPLICE_MID {
            continue;
        }
        if kind == OP_LATENCY_FD {
            reactor.latency_poll_armed = false;
            continue;
        }
        if kind == OP_WAKE {
            reactor.wake_poll_armed = false;
            if reactor.mesh != 0 {
                let _ = smp_drain_eventfd(reactor.mesh, reactor.shard_id);
                let efd = smp_eventfd(reactor.mesh, reactor.shard_id);
                if efd >= 0 {
                    let _ = submit_poll_add(reactor.ring, RING_MAIN, efd, POLLIN, false, pack_ud(0, OP_WAKE, 0));
                    reactor.wake_poll_armed = true;
                }
            }
            continue;
        }
        if kind == OP_SIGNAL {
            reactor.signal_poll_armed = false;
            if reactor.signal_fd >= 0 {
                let sig = signalfd_drain(reactor.signal_fd);
                if sig > 0 { reactor.stop_requested = true; }
            }
            continue;
        }
        if kind == OP_ACCEPT {
            OnAccept(res, (fl & CQE_F_MORE) != 0);
            continue;
        }

        // Persistent multishot OP_RECVMSG: buffer bursts per task so UDP datagrams
        // are never dropped when a task is busy, sending, or reaping multiple CQEs.
        if kind == OP_RECVMSG {
            if slot >= task_meta.len || !task_meta[slot].live || task_meta[slot].gen != gen ||
               !task_meta[slot].recvmsg_armed || task_meta[slot].recvmsg_ud != ud {
                if (fl & CQE_F_BUFFER) != 0 {
                    rx_recycle(reactor.ring, bid);
                    shard_metrics.rx_recycled += 1;
                }
                continue;
            }
            let tm .= task_meta[slot];
            if (fl & CQE_F_MORE) == 0 {
                tm.recvmsg_armed = false;
                tm.recvmsg_ud = 0;
            }
            if res >= 0 && (fl & CQE_F_BUFFER) != 0 {
                if tm.waiting_recvmsg && !tm.has_ev {
                    tm.waiting_recvmsg = false;
                    task_wake(slot, Event.Received { rx_id: bid, len: res as u32 });
                } else {
                    task_rx_q_push(tm, bid, res as u32);
                }
            } else if res < 0 {
                if res == -125 && !tm.waiting_recvmsg {
                    continue;
                }
                if tm.waiting_recvmsg && !tm.has_ev {
                    tm.waiting_recvmsg = false;
                    task_wake(slot, cqe_to_event(kind, res, fl, bid));
                }
            }
            continue;
        }

        // Validate generation and active op_ud before waking task; always recycle PBUF_RING buffer on stale CQE!
        if slot >= task_meta.len || !task_meta[slot].live || task_meta[slot].gen != gen ||
           task_meta[slot].op_ud != ud {
            if (fl & CQE_F_BUFFER) != 0 {
                rx_recycle(reactor.ring, bid);
                shard_metrics.rx_recycled += 1;
            }
            continue;
        }

        let ev = cqe_to_event(kind, res, fl, bid);
        task_wake(slot, ev);
    }
}

// ---- Sync primitive wakeup helpers (wired to task_wake) ----
fn reactor_sem_release(sid: u32, units: u32) {
    var slots: u32[>..] = [];
    var gens: u32[>..] = [];
    let n = sem_release(sid, units, slots, gens);
    for i in n {
        let s = slots[i];
        let g = gens[i];
        if s < task_meta.len && task_meta[s].live && task_meta[s].gen == g {
            task_wake(s, Event.Acquired);
        }
    }
}

fn reactor_gate_leave(gid: u32) {
    var ws: u32 = 0;
    var wg: u32 = 0;
    if gate_leave(gid, ws, wg) {
        if ws < task_meta.len && task_meta[ws].live && task_meta[ws].gen == wg {
            task_wake(ws, Event.Acquired);
        }
    }
}

// ---- One full Seastar/Glommio reactor turn ----
// Generic HOFs `OnAccept(fd: i32, more: bool)`, `OnStep(slot: u32, ev: Event) -> Wait, bool`,
// and `OnSmp()` are inlined by Goose with zero virtual-call overhead.
fn reactor_poll_once<OnAccept, OnStep, OnSmp>(allow_sleep: bool) -> bool {
    var ud_buf: u64[256] = [0; 256];
    var res_buf: i32[256] = [0; 256];
    var fl_buf: u32[256] = [0; 256];
    var bid_buf: u16[256] = [0; 256];

    reactor.now_ns = now_ns();
    if reactor.stall != 0 {
        stall_enter_turn(reactor.stall, reactor.shard_id, reactor.now_ns, 0, 0);
    }

    var did_work = false;

    // 1. Reap CQEs in priority order: latency_ring -> poll_ring -> main_ring
    if reactor.enable_latency_ring {
        if reactor_reap_ring(RING_LATENCY, ud_buf[..], res_buf[..], fl_buf[..], bid_buf[..], OnAccept) > 0 {
            did_work = true;
        }
    }
    if reactor.enable_poll_ring {
        if reactor_reap_ring(RING_POLL, ud_buf[..], res_buf[..], fl_buf[..], bid_buf[..], OnAccept) > 0 {
            did_work = true;
        }
    }
    if reactor_reap_ring(RING_MAIN, ud_buf[..], res_buf[..], fl_buf[..], bid_buf[..], OnAccept) > 0 {
        did_work = true;
    }

    // 2. Drain inbound SMP / alien messages
    OnSmp();

    // 3. Advance hierarchical TimerWheel
    {
        var exp_slots: u32[>..] = [];
        var exp_gens: u32[>..] = [];
        let expired = timer_tick(reactor.now_ns, exp_slots, exp_gens);
        if expired > 0 {
            did_work = true;
            for i in expired {
                let s = exp_slots[i];
                let g = exp_gens[i];
                if s < task_meta.len && task_meta[s].live && task_meta[s].gen == g {
                    let tm .= task_meta[s];
                    tm.timer .= null;
                    tm.waiting_recvmsg = false;
                    if tm.op_ud != 0 {
                        let _ = submit_cancel(reactor.ring, tm.op_ring, tm.op_ud, pack_ud(0, OP_CANCEL, 0));
                        tm.op_ud = 0;
                    }
                    shard_metrics.timeouts += 1;
                    task_wake(s, Event.TimedOut);
                }
            }
        }
    }

    // 4. Run ready tasks via CFS SchedGroups up to dynamic task_quota
    sched_begin_turn(reactor.now_ns);
    while sched_has_ready() {
        let slot, gid, ok = sched_pick();
        guard ok else { break; }
        guard slot < task_meta.len && task_meta[slot].live && task_meta[slot].has_ev else { continue; }
        let ev = task_meta[slot].pending_ev;
        task_meta[slot].has_ev = false;

        let t_start = reactor.now_ns;
        if reactor.stall != 0 {
            stall_enter_turn(reactor.stall, reactor.shard_id, t_start, gid as u32, slot);
        }
        let w, more = OnStep(slot, ev);
        did_work = true;
        let t_end = now_ns();
        reactor.now_ns = t_end;
        sched_charge(gid, if t_end > t_start { t_end - t_start } else { 1 });

        if more {
            reactor_submit_wait(slot, w);
        } else {
            task_release(slot);
        }

        if need_preempt(if reactor.enable_latency_ring { reactor.ring } else { 0 }, reactor.now_ns) {
            break;
        }
    }

    // 5. Check memory_reclaimer slab pressure
    reactor.reclaim_level = reclaim_pressure(reactor.ring, reactor.tx_small_cap, reactor.tx_large_cap, reactor.dma_cap);
    if reactor.reclaim_level > 0 { shard_metrics.reclaim_runs += 1; }

    // 6. Flush SQEs across active rings
    if reactor.enable_latency_ring { let _ = ring_submit(reactor.ring, RING_LATENCY); }
    if reactor.enable_poll_ring    { let _ = ring_submit(reactor.ring, RING_POLL); }
    let _ = ring_submit(reactor.ring, RING_MAIN);

    if did_work {
        reactor.idle_since_ns = 0;
        if reactor.stall != 0 { stall_leave_turn(reactor.stall, reactor.shard_id); }
        return true;
    }

    // 7. Sleep / Spin decision
    if !allow_sleep || sched_has_ready() || reactor.stop_requested {
        if reactor.stall != 0 { stall_leave_turn(reactor.stall, reactor.shard_id); }
        return false;
    }

    match reactor.policy {
        BusyPoll => {
            shard_metrics.spin_hits += 1;
            if reactor.stall != 0 { stall_leave_turn(reactor.stall, reactor.shard_id); }
            return false;
        },
        Adaptive a => {
            if reactor.idle_since_ns == 0 { reactor.idle_since_ns = reactor.now_ns; }
            if reactor.now_ns - reactor.idle_since_ns < (a.spin_budget_us as u64) * 1000 {
                shard_metrics.spin_hits += 1;
                if reactor.stall != 0 { stall_leave_turn(reactor.stall, reactor.shard_id); }
                return false;
            }
        },
        Sleep => {},
    }

    // Arm latency_ring fd poll on main_ring before parking (Glommio trick)
    if reactor.enable_latency_ring && !reactor.latency_poll_armed {
        if ring_has_cqes(reactor.ring, RING_LATENCY) {
            if reactor.stall != 0 { stall_leave_turn(reactor.stall, reactor.shard_id); }
            return true;
        }
        let _ = arm_latency_poll(reactor.ring, pack_ud(0, OP_LATENCY_FD, 0));
        reactor.latency_poll_armed = true;
    }

    // Seastar sleeping-flag Dekker check before io_uring_enter
    if reactor.mesh != 0 {
        if !smp_prepare_sleep(reactor.mesh, reactor.shard_id) {
            if reactor.stall != 0 { stall_leave_turn(reactor.stall, reactor.shard_id); }
            return true;
        }
    }

    let timeout_ns = timer_next_deadline_ns(reactor.now_ns);
    if reactor.stall != 0 { stall_leave_turn(reactor.stall, reactor.shard_id); }
    shard_metrics.uring_enters += 1;
    let got = ring_submit_and_wait(reactor.ring, RING_MAIN, 1, timeout_ns, ud_buf[..], res_buf[..], fl_buf[..], bid_buf[..]);
    if reactor.mesh != 0 { smp_mark_awake(reactor.mesh, reactor.shard_id); }
    if got > 0 {
        reactor_process_cqes(got, ud_buf[..], res_buf[..], fl_buf[..], bid_buf[..], OnAccept);
        return true;
    }
    return false;
}

// ---- Core composable coroutine helpers ----
coro fn sleep_ms(ms: u32) -> bool resume Event {
    return match yield (Wait.Sleep { ms: ms }) as (TimedOut, Cancel) {
        TimedOut => true,
        Cancel   => false,
    };
}

coro fn yield_now() -> bool resume Event {
    return match yield Wait.Yield as (Acquired, Cancel) {
        Acquired => true,
        Cancel   => false,
    };
}
