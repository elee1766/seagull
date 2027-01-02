// Core per-shard reactor engine (Seastar + Glommio on Goose).
// 100% flat thread_fn-safe per-shard globals (each `thread_fn` shard gets its own
// independent reactor, zero-copy Goose-owned RX/TX/DMA arenas, multishot TCP RECV
// + UDP RECVMSG FIFO queues, TimerWheel, CFS SchedGroups, and Sync primitives).
namespace seagull;
import std;
import types;
import uring;
import timer;
import sched;
import sync;
import smp;
import metrics;

const CQE_BATCH_CAP:   i64 = 256;
const MAX_SHARD_CONNS: i64 = 2048;
const CONN_NONE:       u32 = 0xFFFFFFFF;
const RX_Q_NONE:       u32 = 0xFFFFFFFF;
const RES_NONE:        u32 = 0xFFFFFFFF;
const RES_SLAB_BYTES:  i64 = 4096;

// ---- Zero-copy Goose-owned RX / TX / DMA backing arenas (flat, per-shard) ----
var reactor_rx_arena:       u8[>..] = [];
var reactor_tx_small_arena: u8[>..] = [];
var reactor_tx_large_arena: u8[>..] = [];
var reactor_dma_arena:      u8[>..] = [];

// ---- Flat residual framing slabs for TCP StreamBuf (0 bytes idle) ----
var rx_tail_buf:  u8[>..]  = [];
var rx_tail_free: u32[>..] = [];

// ---- Flat connection table (stable addresses across yields & thread_fn-safe) ----
struct Conn {
    fd:        i32  = -1,
    fixed:     bool = false,
    ring:      u64  = 0,
    rx_held:   i32  = -1,
    tx_held:   i32  = -1,
    res_slab:  u32  = RES_NONE,
    res_len:   u32  = 0,
    peer:      Addr = Addr.V4 { ip: [0, 0, 0, 0], port: 0 },
    user_tag:  u64  = 0,
    conn_id:   u32  = 0,
    in_use:    bool = false,
}

var conns:       Conn[2048] = [Conn { .. }; 2048];
var conn_free:   u32[>..]   = [];
var conn_in_use: u32        = 0;

// ---- Flat per-task multishot RX FIFO queue (shared by TCP OP_RECV & UDP OP_RECVMSG) ----
struct RxQueueNode {
    rx_id: u16,
    len:   u32,
    next:  u32,
}

var rx_queue:  RxQueueNode[>..] = [];
var rx_q_free: u32[>..]         = [];
var rx_q_live: u32              = 0;

// ---- Flat per-shard task metadata table ----
struct TaskMeta {
    gen:        u32,
    sync_gen:   u32,
    live:       bool,
    group:      u8,
    op_ring:    u32,
    op_ud:      u64,
    rx_armed:   bool,
    rx_kind:    u8,
    rx_seen:    u8,
    rx_fd:      i32,
    rx_fixed:   bool,
    rx_ring:    u32,
    rx_ud:      u64,
    waiting_rx: bool,
    rx_err:     i32,
    rx_head:    u32,
    rx_tail:    u32,
    pending_ev: Event,
    has_ev:     bool,
    timer_id:   u32,
    conn_id:    u32,
}

var task_meta: TaskMeta[>..] = [];
var task_free: u32[>..]      = [];

// ---- Shard configuration & runtime state ----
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
    rx_total:            u32        = 0,
    rx_size:             u32        = 0,
    tx_small_cap:        u32        = 0,
    tx_small_size:       u32        = 0,
    tx_large_cap:        u32        = 0,
    tx_large_size:       u32        = 0,
    dma_cap:             u32        = 0,
    dma_size:            u32        = 0,
    dma_base_off:        u32        = 0,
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

// ---- Zero-copy direct slice views into kernel RX / TX / DMA arenas ----

// Returns a direct zero-copy read-only slice into kernel PBUF_RING buffer `rx_id`.
// Valid until `rx_recycle(reactor.ring, rx_id)` is called.
fn rx_slice(rx_id: u16, offset: u32, len: u32) -> const u8[:] {
    let id = rx_id as i64;
    let rsz = reactor.rx_size as i64;
    let base = id * rsz + offset;
    let end = base + len;
    if len == 0 || id >= reactor.rx_total || base < 0 || end > reactor_rx_arena.len {
        return reactor_rx_arena[0..0];
    }
    return reactor_rx_arena[base..end];
}

// Returns a direct zero-copy mutable slice into small or large TX slab `tx_id`.
// Valid until `tx_free(reactor.ring, tx_id)` is called.
fn tx_slice(tx_id: u16) -> u8[:] {
    if (tx_id & 0x8000) != 0 {
        let idx = (tx_id & 0x7FFF) as i64;
        let tsz = reactor.tx_large_size as i64;
        let base = idx * tsz;
        let end = base + tsz;
        if idx >= reactor.tx_large_cap || end > reactor_tx_large_arena.len {
            return reactor_tx_large_arena[0..0];
        }
        return reactor_tx_large_arena[base..end];
    }
    let idx = tx_id as i64;
    let tsz = reactor.tx_small_size as i64;
    let base = idx * tsz;
    let end = base + tsz;
    if idx >= reactor.tx_small_cap || end > reactor_tx_small_arena.len {
        return reactor_tx_small_arena[0..0];
    }
    return reactor_tx_small_arena[base..end];
}

// Returns a direct zero-copy 4 KiB-aligned mutable slice into DMA slab `dma_id`.
// Valid until `dma_free(reactor.ring, dma_id)` is called.
fn dma_slice(dma_id: u16) -> u8[:] {
    let idx = dma_id as i64;
    let dsz = reactor.dma_size as i64;
    let base = reactor.dma_base_off + idx * dsz;
    let end = base + dsz;
    if idx >= reactor.dma_cap || end > reactor_dma_arena.len {
        return reactor_dma_arena[0..0];
    }
    return reactor_dma_arena[base..end];
}

// ---- Residual slab helpers ----
fn res_slab_alloc() -> u32 {
    if rx_tail_free.len > 0 {
        return rx_tail_free.pop();
    }
    let slab_id = (rx_tail_buf.len / RES_SLAB_BYTES) as u32;
    rx_tail_buf.resize(rx_tail_buf.len + RES_SLAB_BYTES, 0);
    return slab_id;
}

fn res_slab_free(slab_id: u32) {
    if slab_id != RES_NONE {
        rx_tail_free.push(slab_id);
    }
}

// Returns a direct zero-copy read-only slice of `c`'s residual framing bytes.
fn conn_residual(c: const Conn&) -> const u8[:] {
    if c.res_slab == RES_NONE || c.res_len == 0 {
        return rx_tail_buf[0..0];
    }
    let base = c.res_slab * RES_SLAB_BYTES;
    let end = base + c.res_len;
    if end > rx_tail_buf.len {
        return rx_tail_buf[0..0];
    }
    return rx_tail_buf[base..end];
}

fn conn_residual_len(c: const Conn&) -> i64 {
    return c.res_len;
}

fn conn_set_residual(c: Conn&, data: const u8[:]) {
    if data.len == 0 {
        conn_clear_residual(c);
        return;
    }
    let n = if data.len > RES_SLAB_BYTES { RES_SLAB_BYTES } else { data.len };
    if c.res_slab == RES_NONE {
        c.res_slab = res_slab_alloc();
    }
    let base = c.res_slab * RES_SLAB_BYTES;
    rx_tail_buf[base..base + n].copy_from(data[..n]);
    c.res_len = n as u32;
}

fn conn_clear_residual(c: Conn&) {
    if c.res_slab != RES_NONE {
        res_slab_free(c.res_slab);
        c.res_slab = RES_NONE;
    }
    c.res_len = 0;
}

fn conn_consume_residual(c: Conn&, consumed: i64) {
    let rlen = c.res_len as i64;
    if consumed <= 0 {
        return;
    }
    if consumed >= rlen || c.res_slab == RES_NONE {
        conn_clear_residual(c);
        return;
    }
    let rem = rlen - consumed;
    let base = c.res_slab * RES_SLAB_BYTES;
    for i in rem {
        rx_tail_buf[base + i] = rx_tail_buf[base + consumed + i];
    }
    c.res_len = rem as u32;
}

// ---- Connection table lifecycle ----
fn conn_alloc(fd: i32, fixed: bool, peer: Addr) -> u32 {
    if conn_free.len == 0 {
        return CONN_NONE;
    }
    let cid = conn_free.pop();
    conns[cid] = Conn {
        fd:       fd,
        fixed:    fixed,
        ring:     reactor.ring,
        rx_held:  -1,
        tx_held:  -1,
        res_slab: RES_NONE,
        res_len:  0,
        peer:     peer,
        user_tag: 0,
        conn_id:  cid,
        in_use:   true,
    };
    conn_in_use += 1;
    shard_metrics.conns_accepted += 1;
    shard_metrics.conns_active += 1;
    return cid;
}

fn conn_park_rx(c: Conn&, rx_id: u16) {
    if c.rx_held >= 0 && c.ring != 0 {
        rx_recycle(c.ring, c.rx_held as u16);
        shard_metrics.rx_recycled += 1;
    }
    c.rx_held = rx_id;
}

fn conn_clear_rx(c: Conn&) {
    if c.rx_held >= 0 && c.ring != 0 {
        rx_recycle(c.ring, c.rx_held as u16);
        shard_metrics.rx_recycled += 1;
    }
    c.rx_held = -1;
}

fn conn_park_tx(c: Conn&, tx_id: u16) {
    if c.tx_held >= 0 && c.ring != 0 {
        tx_free(c.ring, c.tx_held as u16);
    }
    c.tx_held = tx_id;
}

fn conn_clear_tx(c: Conn&) {
    if c.tx_held >= 0 && c.ring != 0 {
        tx_free(c.ring, c.tx_held as u16);
    }
    c.tx_held = -1;
}

fn conn_release(cid: u32) {
    if cid == CONN_NONE || cid >= MAX_SHARD_CONNS {
        return;
    }
    let c .= conns[cid];
    if !c.in_use {
        return;
    }
    let fd = c.fd;
    let fixed = c.fixed;
    let ring = c.ring;
    conn_clear_rx(c);
    conn_clear_tx(c);
    conn_clear_residual(c);
    c.fd = -1;
    c.ring = 0;
    c.in_use = false;
    if conn_in_use > 0 { conn_in_use -= 1; }
    conn_free.push(cid);
    if fd >= 0 && ring != 0 {
        let _ = submit_close(ring, RING_MAIN, fd, fixed, pack_ud(0, OP_CLOSE, 0));
        if fixed { file_release_slot(ring, fd as u32); }
    }
    if shard_metrics.conns_active > 0 { shard_metrics.conns_active -= 1; }
    shard_metrics.conns_closed += 1;
}

fn conn_active_count() -> u32 {
    return conn_in_use;
}

fn rx_queue_active_count() -> u32 {
    return rx_q_live;
}

// ---- Per-task multishot RX FIFO helpers ----
fn task_rx_q_push(tm: TaskMeta&, rx_id: u16, len: u32) {
    var nid: u32 = 0;
    if rx_q_free.len > 0 {
        nid = rx_q_free.pop();
        rx_queue[nid] = RxQueueNode { rx_id: rx_id, len: len, next: RX_Q_NONE };
    } else {
        nid = rx_queue.len as u32;
        rx_queue.push(RxQueueNode { rx_id: rx_id, len: len, next: RX_Q_NONE });
    }
    let prev = tm.rx_tail;
    if prev != RX_Q_NONE {
        rx_queue[prev].next = nid;
    } else {
        tm.rx_head = nid;
    }
    tm.rx_tail = nid;
    rx_q_live += 1;
}

fn task_rx_q_pop(tm: TaskMeta&) -> u16, u32, bool {
    let head = tm.rx_head;
    if head == RX_Q_NONE {
        return 0, 0, false;
    }
    let rx_id = rx_queue[head].rx_id;
    let len = rx_queue[head].len;
    let nxt = rx_queue[head].next;
    tm.rx_head = nxt;
    if nxt == RX_Q_NONE {
        tm.rx_tail = RX_Q_NONE;
    }
    rx_q_free.push(head);
    if rx_q_live > 0 { rx_q_live -= 1; }
    return rx_id, len, true;
}

fn task_cancel_rx(tm: TaskMeta&) {
    tm.waiting_rx = false;
    if tm.rx_armed && reactor.ring != 0 {
        let _ = submit_cancel(reactor.ring, tm.rx_ring, tm.rx_ud, pack_ud(0, OP_CANCEL, 0));
    }
    tm.rx_armed = false;
    tm.rx_kind = 0;
    tm.rx_seen = 0;
    tm.rx_fd = -1;
    tm.rx_fixed = false;
    tm.rx_ring = RING_MAIN;
    tm.rx_ud = 0;
    tm.rx_err = 0;
    loop {
        let rx_id, rlen, ok = task_rx_q_pop(tm);
        guard ok else { break; }
        if rlen > 0 && reactor.ring != 0 {
            rx_recycle(reactor.ring, rx_id);
            shard_metrics.rx_recycled += 1;
        }
    }
}

// ---- Reactor lifecycle ----
fn reactor_init(cfg: ReactorConfig) -> bool {
    // Size Goose-owned backing arenas for zero-copy rx_slice / tx_slice / dma_slice
    let rx_size: u32 = if cfg.rx_size == 0 { 4096 } else { cfg.rx_size };
    var rx_total: u32 = cfg.rx_count;
    if cfg.rx_count > 0 && cfg.enable_latency_ring {
        let lat_cnt: u32 = if cfg.rx_count <= 1024 { cfg.rx_count } else { 1024 };
        rx_total = cfg.rx_count + lat_cnt;
    }
    let tx_s_size: u32 = if cfg.tx_small_size == 0 { 4096 } else { cfg.tx_small_size };
    let tx_l_size: u32 = if cfg.tx_large_size == 0 { 65536 } else { cfg.tx_large_size };
    let raw_dma_sz: u32 = if cfg.dma_size == 0 { 4096 } else { cfg.dma_size };
    let dma_size: u32 = ((raw_dma_sz + 4095) / 4096) * 4096;

    reactor_rx_arena.clear();
    if rx_total > 0 {
        reactor_rx_arena.resize((rx_total as i64) * rx_size, 0);
    }
    reactor_tx_small_arena.clear();
    if cfg.tx_small_count > 0 {
        reactor_tx_small_arena.resize((cfg.tx_small_count as i64) * tx_s_size, 0);
    }
    reactor_tx_large_arena.clear();
    if cfg.tx_large_count > 0 {
        reactor_tx_large_arena.resize((cfg.tx_large_count as i64) * tx_l_size, 0);
    }
    reactor_dma_arena.clear();
    var dma_off: u32 = 0;
    if cfg.dma_count > 0 {
        reactor_dma_arena.resize((cfg.dma_count as i64) * dma_size + 4096, 0);
        dma_off = align_offset_4k(reactor_dma_arena[..]);
    }
    let dma_end = dma_off + (cfg.dma_count as i64) * dma_size;

    let r = ring_create_backend_external(
        backend_to_u32(cfg.backend),
        cfg.sq_entries,
        reactor_rx_arena[..], cfg.rx_count, rx_size,
        reactor_tx_small_arena[..], cfg.tx_small_count, tx_s_size,
        reactor_tx_large_arena[..], cfg.tx_large_count, tx_l_size,
        if cfg.dma_count > 0 { reactor_dma_arena[dma_off..dma_end] } else { reactor_dma_arena[0..0] },
        cfg.dma_count, dma_size,
        cfg.fixed_files_cap,
        cfg.enable_latency_ring,
        cfg.enable_poll_ring,
    );
    if r == 0 { return false; }

    let t0 = now_ns();
    timer_init(t0);
    sched_init(cfg.task_quota_us);
    metrics_reset();

    // Reset flat pools
    rx_queue.clear();
    rx_q_free.clear();
    rx_q_live = 0;
    rx_tail_buf.clear();
    rx_tail_free.clear();
    task_meta.clear();
    task_free.clear();
    conn_free.clear();
    conn_in_use = 0;
    var ci: i64 = MAX_SHARD_CONNS;
    while ci > 0 {
        ci -= 1;
        conns[ci].in_use = false;
        conns[ci].fd = -1;
        conns[ci].ring = 0;
        conns[ci].rx_held = -1;
        conns[ci].tx_held = -1;
        conns[ci].res_slab = RES_NONE;
        conns[ci].res_len = 0;
        conn_free.push(ci as u32);
    }

    reactor = ReactorState {
        ring: r,
        mesh: cfg.smp_mesh,
        stall: cfg.stall_detector,
        shard_id: cfg.shard_id,
        num_shards: cfg.num_shards,
        now_ns: t0,
        idle_since_ns: 0,
        rx_total: rx_total,
        rx_size: rx_size,
        tx_small_cap: cfg.tx_small_count,
        tx_small_size: tx_s_size,
        tx_large_cap: cfg.tx_large_count,
        tx_large_size: tx_l_size,
        dma_cap: cfg.dma_count,
        dma_size: dma_size,
        dma_base_off: dma_off,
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

fn reactor_shutdown() {
    for &tm in task_meta {
        if tm.live {
            if tm.timer_id != TIMER_NONE {
                timer_cancel(tm.timer_id);
                tm.timer_id = TIMER_NONE;
            }
            task_cancel_rx(tm);
            if tm.conn_id != CONN_NONE {
                let cid = tm.conn_id;
                tm.conn_id = CONN_NONE;
                conn_release(cid);
            }
            tm.live = false;
            tm.gen += 1;
        }
    }
    if reactor.ring != 0 {
        let _ = ring_submit(reactor.ring, RING_MAIN);
        ring_destroy(reactor.ring);
        reactor.ring = 0;
    }
    rx_queue.clear();
    rx_q_free.clear();
    rx_q_live = 0;
    reactor_rx_arena.clear();
    reactor_tx_small_arena.clear();
    reactor_tx_large_arena.clear();
    reactor_dma_arena.clear();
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
        tm.sync_gen += 1;
        tm.live = true;
        tm.group = group;
        tm.op_ring = RING_MAIN;
        tm.op_ud = 0;
        tm.rx_armed = false;
        tm.rx_kind = 0;
        tm.rx_seen = 0;
        tm.rx_fd = -1;
        tm.rx_fixed = false;
        tm.rx_ring = RING_MAIN;
        tm.rx_ud = 0;
        tm.waiting_rx = false;
        tm.rx_err = 0;
        tm.rx_head = RX_Q_NONE;
        tm.rx_tail = RX_Q_NONE;
        tm.pending_ev = Event.Started;
        tm.has_ev = false;
        tm.timer_id = TIMER_NONE;
        tm.conn_id = CONN_NONE;
    } else {
        slot = task_meta.len as u32;
        task_meta.push(TaskMeta {
            gen: 1,
            sync_gen: 1,
            live: true,
            group: group,
            op_ring: RING_MAIN,
            op_ud: 0,
            rx_armed: false,
            rx_kind: 0,
            rx_seen: 0,
            rx_fd: -1,
            rx_fixed: false,
            rx_ring: RING_MAIN,
            rx_ud: 0,
            waiting_rx: false,
            rx_err: 0,
            rx_head: RX_Q_NONE,
            rx_tail: RX_Q_NONE,
            pending_ev: Event.Started,
            has_ev: false,
            timer_id: TIMER_NONE,
            conn_id: CONN_NONE,
        });
    }
    return slot;
}

fn task_attach_conn(slot: u32, cid: u32) {
    guard slot < task_meta.len else { return; }
    let tm .= task_meta[slot];
    if tm.conn_id != CONN_NONE && tm.conn_id != cid {
        conn_release(tm.conn_id);
    }
    tm.conn_id = cid;
}

fn task_release(slot: u32) {
    guard slot < task_meta.len else { return; }
    let tm .= task_meta[slot];
    guard tm.live else { return; }
    if tm.timer_id != TIMER_NONE {
        timer_cancel(tm.timer_id);
        tm.timer_id = TIMER_NONE;
    }
    if tm.op_ud != 0 && reactor.ring != 0 {
        let _ = submit_cancel(reactor.ring, tm.op_ring, tm.op_ud, pack_ud(0, OP_CANCEL, 0));
        tm.op_ud = 0;
    }
    task_cancel_rx(tm);
    if tm.conn_id != CONN_NONE {
        let cid = tm.conn_id;
        tm.conn_id = CONN_NONE;
        conn_release(cid);
    }
    tm.live = false;
    tm.has_ev = false;
    tm.gen += 1;
    tm.sync_gen += 1;
    task_free.push(slot);
}

fn task_wake(slot: u32, ev: Event) {
    guard slot < task_meta.len else { return; }
    let tm .= task_meta[slot];
    guard tm.live else { return; }
    if tm.timer_id != TIMER_NONE {
        timer_cancel(tm.timer_id);
        tm.timer_id = TIMER_NONE;
    }
    tm.op_ud = 0;
    tm.sync_gen += 1;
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
    task_cancel_rx(tm);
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
    if tm.timer_id != TIMER_NONE {
        timer_cancel(tm.timer_id);
    }
    tm.timer_id = timer_arm(timeout_ms, slot, tm.gen);
}

// ---- Case functions for Wait dispatch (Goose spec §8.2) ----
// Both Wait.Recv (TCP) and Wait.RecvMsg (UDP) use persistent multishot SQEs
// backed by the per-task FIFO RX queue so bursts never drop packets and steady-state
// reads cost zero extra SQEs.
fn on_wait(w: Wait.Recv, slot: u32) {
    let tm .= task_meta[slot];
    if tm.rx_armed && (tm.rx_kind != OP_RECV || tm.rx_fd != w.fd || tm.rx_fixed != w.fixed) {
        task_cancel_rx(tm);
        tm.gen += 1;
    }
    let q_rx_id, q_len, q_ok = task_rx_q_pop(tm);
    if q_ok {
        tm.waiting_rx = false;
        task_wake(slot, Event.Received { rx_id: q_rx_id, len: q_len });
        return;
    }
    if tm.rx_err != 0 {
        let err = tm.rx_err;
        tm.rx_err = 0;
        tm.waiting_rx = false;
        task_wake(slot, cqe_to_event(OP_RECV, err, 0, 0));
        return;
    }
    tm.waiting_rx = true;
    tm.op_ud = 0;
    if !tm.rx_armed {
        let tr = target_ring_for_group(tm.group);
        let ud = pack_ud(tm.gen, OP_RECV, slot);
        // Adaptive multishot: 1st recv on a TCP connection is oneshot so short-lived
        // Connection: close sockets incur zero OP_ASYNC_CANCEL overhead on teardown;
        // 2nd+ recv promotes to persistent IORING_RECV_MULTISHOT for keep-alive/streaming.
        let use_mshot = tm.rx_seen > 0;
        let rc = submit_recv(reactor.ring, tr, w.fd, w.fixed, use_mshot, ud);
        if rc < 0 {
            tm.waiting_rx = false;
            task_wake(slot, Event.Err { code: -rc });
            return;
        }
        tm.rx_armed = true;
        tm.rx_kind = OP_RECV;
        tm.rx_fd = w.fd;
        tm.rx_fixed = w.fixed;
        tm.rx_ring = tr;
        tm.rx_ud = ud;
        shard_metrics.sqes_submitted += 1;
    }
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
    if tm.rx_armed && (tm.rx_kind != OP_RECVMSG || tm.rx_fd != w.fd || tm.rx_fixed != w.fixed) {
        task_cancel_rx(tm);
        tm.gen += 1;
    }
    let q_rx_id, q_len, q_ok = task_rx_q_pop(tm);
    if q_ok {
        tm.waiting_rx = false;
        task_wake(slot, Event.Received { rx_id: q_rx_id, len: q_len });
        return;
    }
    if tm.rx_err != 0 {
        let err = tm.rx_err;
        tm.rx_err = 0;
        tm.waiting_rx = false;
        task_wake(slot, cqe_to_event(OP_RECVMSG, err, 0, 0));
        return;
    }
    tm.waiting_rx = true;
    tm.op_ud = 0;
    if !tm.rx_armed {
        let tr = target_ring_for_group(tm.group);
        let ud = pack_ud(tm.gen, OP_RECVMSG, slot);
        let rc = submit_recvmsg(reactor.ring, tr, w.fd, w.fixed, true, ud);
        if rc < 0 {
            tm.waiting_rx = false;
            task_wake(slot, Event.Err { code: -rc });
            return;
        }
        tm.rx_armed = true;
        tm.rx_kind = OP_RECVMSG;
        tm.rx_fd = w.fd;
        tm.rx_fixed = w.fixed;
        tm.rx_ring = tr;
        tm.rx_ud = ud;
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
    if tm.timer_id != TIMER_NONE {
        timer_cancel(tm.timer_id);
    }
    tm.timer_id = timer_arm(w.ms, slot, tm.gen);
}

fn on_wait(w: Wait.WaitSem, slot: u32) {
    let tm .= task_meta[slot];
    tm.op_ud = 0;
    if sem_try_acquire(w.sem_id, w.units) {
        task_wake(slot, Event.Acquired);
        return;
    }
    tm.sync_gen += 1;
    sem_enqueue_waiter(w.sem_id, w.units, slot, tm.sync_gen);
    arm_task_timeout(slot, w.timeout_ms);
}

fn on_wait(w: Wait.WaitGate, slot: u32) {
    let tm .= task_meta[slot];
    tm.op_ud = 0;
    tm.sync_gen += 1;
    if gate_begin_close(w.gate_id, slot, tm.sync_gen) {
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
    tm.sync_gen += 1;
    chan_enqueue_rx(w.chan_id, slot, tm.sync_gen);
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
        if code == 104 || code == 32 || code == 108 {
            return Event.Closed;
        }
        if code == 125 {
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

        // Persistent multishot OP_RECV (TCP) & OP_RECVMSG (UDP): buffer bursts per task
        // so data & EOF are never dropped when a task is busy, sending, or reaping bursts.
        if kind == OP_RECV || kind == OP_RECVMSG {
            if slot >= task_meta.len || !task_meta[slot].live || task_meta[slot].gen != gen ||
               !task_meta[slot].rx_armed || task_meta[slot].rx_ud != ud {
                if (fl & CQE_F_BUFFER) != 0 {
                    rx_recycle(reactor.ring, bid);
                    shard_metrics.rx_recycled += 1;
                }
                continue;
            }
            let tm .= task_meta[slot];
            if (fl & CQE_F_MORE) == 0 {
                tm.rx_armed = false;
                tm.rx_ud = 0;
            }
            if res > 0 && (fl & CQE_F_BUFFER) != 0 {
                if tm.rx_seen < 255 {
                    tm.rx_seen += 1;
                }
                if tm.waiting_rx && !tm.has_ev {
                    tm.waiting_rx = false;
                    task_wake(slot, Event.Received { rx_id: bid, len: res as u32 });
                } else {
                    task_rx_q_push(tm, bid, res as u32);
                }
            } else if res == 0 {
                if (fl & CQE_F_BUFFER) != 0 {
                    rx_recycle(reactor.ring, bid);
                    shard_metrics.rx_recycled += 1;
                }
                if tm.waiting_rx && !tm.has_ev {
                    tm.waiting_rx = false;
                    task_wake(slot, Event.Received { rx_id: 0, len: 0 });
                } else {
                    task_rx_q_push(tm, 0, 0);
                }
            } else if res < 0 {
                if (fl & CQE_F_BUFFER) != 0 {
                    rx_recycle(reactor.ring, bid);
                    shard_metrics.rx_recycled += 1;
                }
                if res == -125 && !tm.waiting_rx {
                    continue;
                }
                if tm.waiting_rx && !tm.has_ev {
                    tm.waiting_rx = false;
                    task_wake(slot, cqe_to_event(kind, res, fl, 0));
                } else if res != -105 && tm.rx_err == 0 {
                    tm.rx_err = res;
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
        if s < task_meta.len && task_meta[s].live && task_meta[s].sync_gen == g {
            task_wake(s, Event.Acquired);
        }
    }
}

fn reactor_gate_leave(gid: u32) {
    var ws: u32 = 0;
    var wg: u32 = 0;
    if gate_leave(gid, ws, wg) {
        if ws < task_meta.len && task_meta[ws].live && task_meta[ws].sync_gen == wg {
            task_wake(ws, Event.Acquired);
        }
    }
}

// ---- One full Seastar/Glommio reactor turn ----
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
                    tm.timer_id = TIMER_NONE;
                    tm.waiting_rx = false;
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
