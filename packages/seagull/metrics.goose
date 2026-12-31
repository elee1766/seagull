// Zero-lock per-shard metrics and variable-mode `TraceEvent..` flight recorder.
namespace seagull;
import std;
import types;

// Zero-lock per-shard counters (plain increments on owning shard thread, zero atomics).
struct ShardMetrics {
    conns_accepted: u64 = 0,
    conns_active:   u32 = 0,
    conns_closed:   u64 = 0,
    timeouts:       u64 = 0,
    sqes_submitted: u64 = 0,
    cqes_reaped:    u64 = 0,
    uring_enters:   u64 = 0,
    spin_hits:      u64 = 0,
    rx_recycled:    u64 = 0,
    tx_alloc_fails: u64 = 0,
    smp_sent:       u64 = 0,
    smp_received:   u64 = 0,
    reclaim_runs:   u64 = 0,
    stalls:         u32 = 0,
}

var shard_metrics: ShardMetrics = ShardMetrics { .. };

fn metrics_reset() {
    shard_metrics = ShardMetrics { .. };
}

// ---- Variable-mode Flight Recorder (`TraceEvent..[>..]`) ----
const TRACE_DEFAULT_MAX_EVENTS: i64 = 4096;
const TRACE_DEFAULT_MAX_BYTES:  i64 = 262144;

enum TraceEvent {
    Accept   { ts_ns: u64, slot: u32, peer: Addr.. },
    Close    { ts_ns: u64, slot: u32, reason: u8, code: i32 },
    Stall    { ts_ns: u64, dur_us: u32, group: u8, slot: u32 },
    Timeout  { ts_ns: u64, slot: u32, kind: u8 },
    DiskSlow { ts_ns: u64, dur_us: u32, bytes: u32, is_write: bool },
}

var trace_ring:       TraceEvent..[>..] = [];
var trace_max_events: i64 = TRACE_DEFAULT_MAX_EVENTS;
var trace_max_bytes:  i64 = TRACE_DEFAULT_MAX_BYTES;
var trace_wraps:      u64 = 0;

// Configure bounded flight-recorder thresholds (event count and packed byte budget).
fn trace_set_limits(max_events: i64, max_bytes: i64) {
    if max_events > 0 {
        trace_max_events = max_events;
    }
    if max_bytes > 0 {
        trace_max_bytes = max_bytes;
    }
}

// Record one variable-mode trace event, clearing the ring in O(1) when either
// the event-count or byte budget is reached.
fn trace_record(ev: TraceEvent..) {
    if trace_ring.len >= trace_max_events || bytes_of(trace_ring).len >= trace_max_bytes {
        trace_ring.clear();
        trace_wraps += 1;
    }
    trace_ring.push(copy(ev));
}

fn trace_count() -> i64 {
    return trace_ring.len;
}

fn trace_bytes_len() -> i64 {
    return bytes_of(trace_ring).len;
}

fn trace_clear() {
    trace_ring.clear();
}

// Snapshot the current flight recorder into a verified-decodable Goose byte image.
fn trace_to_bytes() -> u8[>..] {
    return to_bytes(trace_ring);
}
