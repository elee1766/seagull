// RFC 9002 QUIC Loss Detection RTT estimator and NewReno congestion controller,
// with UDP_GSO burst sizing for seagull_udp.
namespace seagull_quic;

// ---- RFC 9002 Constants ----
const INITIAL_RTT_US:            u64 = 333_000; // kInitialRtt = 333 ms (RFC 9002 §6.2.2)
const GRANULARITY_US:            u64 = 1_000;   // kGranularity = 1 ms (RFC 9002 §6.1.2)
const DEFAULT_MAX_ACK_DELAY_US:  u64 = 25_000;  // 25 ms default transport parameter
const PACKET_THRESHOLD:          u64 = 3;       // kPacketThreshold (RFC 9002 §6.1.1)

const DEFAULT_MAX_DATAGRAM_SIZE: u64 = 1200;    // Matches seagull_udp::DEFAULT_MTU
const INITIAL_WINDOW_PACKETS:    u64 = 10;      // RFC 9002 §7.2
const MIN_WINDOW_PACKETS:        u64 = 2;       // RFC 9002 §7.2
const MAX_GSO_SEGMENTS:          u32 = 64;      // Linux UDP_MAX_SEGMENTS
const SSTHRESH_INFINITY:         u64 = 0xFFFFFFFFFFFFFFFF;

// ---- RFC 9002 Section 5: RTT Estimator ----

struct RttState {
    has_sample:       bool,
    latest_rtt_us:    u64,
    smoothed_rtt_us:  u64,
    rttvar_us:        u64,
    min_rtt_us:       u64,
    max_ack_delay_us: u64,
}

fn rtt_init(max_ack_delay_us: u64 = DEFAULT_MAX_ACK_DELAY_US) -> RttState {
    return RttState {
        has_sample:       false,
        latest_rtt_us:    0,
        smoothed_rtt_us:  INITIAL_RTT_US,
        rttvar_us:        INITIAL_RTT_US / 2,
        min_rtt_us:       0,
        max_ack_delay_us: max_ack_delay_us,
    };
}

// RFC 9002 Section 5.3: UpdateRtt(latest_rtt, ack_delay).
fn rtt_update(r: RttState&, latest_rtt_us: u64, ack_delay_us: u64, handshake_confirmed: bool = true) {
    r.latest_rtt_us = latest_rtt_us;
    if !r.has_sample {
        r.has_sample = true;
        r.min_rtt_us = latest_rtt_us;
        r.smoothed_rtt_us = latest_rtt_us;
        r.rttvar_us = latest_rtt_us / 2;
        return;
    }

    if latest_rtt_us < r.min_rtt_us {
        r.min_rtt_us = latest_rtt_us;
    }

    var clamped_delay = ack_delay_us;
    if handshake_confirmed && clamped_delay > r.max_ack_delay_us {
        clamped_delay = r.max_ack_delay_us;
    }

    var adjusted_rtt = latest_rtt_us;
    if latest_rtt_us >= r.min_rtt_us + clamped_delay {
        adjusted_rtt = latest_rtt_us - clamped_delay;
    }

    let rttvar_sample = if r.smoothed_rtt_us >= adjusted_rtt {
        r.smoothed_rtt_us - adjusted_rtt
    } else {
        adjusted_rtt - r.smoothed_rtt_us
    };

    r.rttvar_us = (3 * r.rttvar_us + rttvar_sample) / 4;
    r.smoothed_rtt_us = (7 * r.smoothed_rtt_us + adjusted_rtt) / 8;
}

// RFC 9002 Section 6.2.1: PTO = smoothed_rtt + max(4 * rttvar, kGranularity) + max_ack_delay.
fn pto_us(r: const RttState&, include_max_ack_delay: bool = true) -> u64 {
    let four_var = 4 * r.rttvar_us;
    let var_term = if four_var > GRANULARITY_US { four_var } else { GRANULARITY_US };
    let delay_term = if include_max_ack_delay { r.max_ack_delay_us } else { 0 };
    return r.smoothed_rtt_us + var_term + delay_term;
}

// Probe Timeout in milliseconds (rounded up to >= 1 ms for Seagull's 1 ms timer wheel),
// with optional exponential backoff `2^pto_count`.
fn pto_ms(r: const RttState&, pto_count: u32 = 0, include_max_ack_delay: bool = true) -> u64 {
    let base = pto_us(r, include_max_ack_delay);
    let shift: u32 = if pto_count > 16 { 16 } else { pto_count };
    let backed_off = base << shift;
    let ms = (backed_off + 999) / 1000;
    return if ms == 0 { 1 } else { ms };
}

// ---- RFC 9002 Section 7: NewReno Congestion Control & UDP_GSO Bursting ----

fn initial_window(max_datagram_size: u64) -> u64 {
    let ten_mss = INITIAL_WINDOW_PACKETS * max_datagram_size;
    let two_mss = MIN_WINDOW_PACKETS * max_datagram_size;
    let floor: u64 = if two_mss > 14720 { two_mss } else { 14720 };
    return if ten_mss < floor { ten_mss } else { floor };
}

fn minimum_window(max_datagram_size: u64) -> u64 {
    return MIN_WINDOW_PACKETS * max_datagram_size;
}

struct CongestionState {
    max_datagram_size:            u64,
    cwnd:                         u64,
    ssthresh:                     u64,
    bytes_in_flight:              u64,
    congestion_recovery_start_us: u64,
    in_recovery:                  bool,
    ca_rem:                       u64,
    ecn_ce_count:                 u64,
}

fn cc_init(max_datagram_size: u64 = DEFAULT_MAX_DATAGRAM_SIZE) -> CongestionState {
    let mss = if max_datagram_size == 0 { DEFAULT_MAX_DATAGRAM_SIZE } else { max_datagram_size };
    return CongestionState {
        max_datagram_size:            mss,
        cwnd:                         initial_window(mss),
        ssthresh:                     SSTHRESH_INFINITY,
        bytes_in_flight:              0,
        congestion_recovery_start_us: 0,
        in_recovery:                  false,
        ca_rem:                       0,
        ecn_ce_count:                 0,
    };
}

fn in_congestion_recovery(c: const CongestionState&, sent_time_us: u64) -> bool {
    return c.in_recovery && sent_time_us <= c.congestion_recovery_start_us;
}

fn on_congestion_event(c: CongestionState&, sent_time_us: u64, now_us: u64) {
    if in_congestion_recovery(c, sent_time_us) {
        return;
    }
    c.in_recovery = true;
    c.congestion_recovery_start_us = now_us;
    c.ssthresh = c.cwnd / 2;
    let min_w = minimum_window(c.max_datagram_size);
    c.cwnd = if c.ssthresh > min_w { c.ssthresh } else { min_w };
    c.ca_rem = 0;
}

// Records newly transmitted in-flight bytes.
fn on_packet_sent(c: CongestionState&, sent_bytes: u64) {
    c.bytes_in_flight += sent_bytes;
}

// RFC 9002 Section 7.3.2: handles acknowledged bytes (slow start & congestion avoidance).
fn on_ack(c: CongestionState&, acked_bytes: u64, sent_time_us: u64, app_limited: bool = false) {
    if acked_bytes >= c.bytes_in_flight {
        c.bytes_in_flight = 0;
    } else {
        c.bytes_in_flight -= acked_bytes;
    }

    if app_limited || in_congestion_recovery(c, sent_time_us) {
        return;
    }

    if c.cwnd < c.ssthresh {
        // Slow Start: increase cwnd by acked bytes.
        c.cwnd += acked_bytes;
    } else {
        // Congestion Avoidance: increase cwnd by (MSS * acked_bytes) / cwnd,
        // carrying the remainder so large cwnds never stall on integer truncation.
        let old_cwnd = c.cwnd;
        let num = c.max_datagram_size * acked_bytes + c.ca_rem;
        c.cwnd += num / old_cwnd;
        c.ca_rem = num % old_cwnd;
    }
}

// RFC 9002 Section 7.3.2: handles detected packet loss.
fn on_loss(c: CongestionState&, lost_bytes: u64, largest_lost_sent_time_us: u64, now_us: u64) {
    if lost_bytes >= c.bytes_in_flight {
        c.bytes_in_flight = 0;
    } else {
        c.bytes_in_flight -= lost_bytes;
    }
    on_congestion_event(c, largest_lost_sent_time_us, now_us);
}

// RFC 9002 Section 7.1: handles an ECN-CE count reported in an ACK_ECN frame.
// Returns true if the CE count increased and triggered a congestion response.
fn on_ecn_ce(c: CongestionState&, new_ce_count: u64, largest_acked_sent_time_us: u64, now_us: u64) -> bool {
    if new_ce_count <= c.ecn_ce_count {
        return false;
    }
    c.ecn_ce_count = new_ce_count;
    on_congestion_event(c, largest_acked_sent_time_us, now_us);
    return true;
}

// RFC 9002 Section 7.6.2: collapses cwnd to minimum_window on persistent congestion.
fn on_persistent_congestion(c: CongestionState&) {
    c.cwnd = minimum_window(c.max_datagram_size);
    c.in_recovery = false;
    c.congestion_recovery_start_us = 0;
    c.ca_rem = 0;
}

// Returns true if `bytes` fit within the available congestion window.
fn can_send(c: const CongestionState&, bytes: u64 = 1) -> bool {
    if c.bytes_in_flight >= c.cwnd {
        return false;
    }
    return (c.cwnd - c.bytes_in_flight) >= bytes;
}

fn available_window(c: const CongestionState&) -> u64 {
    if c.bytes_in_flight >= c.cwnd {
        return 0;
    }
    return c.cwnd - c.bytes_in_flight;
}

// Computes how many full MSS packets fit in one UDP_GSO burst given remaining cwnd,
// bounded by `max_segments` and Linux's UDP_MAX_SEGMENTS (64).
fn gso_burst_len(c: const CongestionState&, max_segments: u32 = MAX_GSO_SEGMENTS) -> u32 {
    if c.bytes_in_flight >= c.cwnd || c.max_datagram_size == 0 || max_segments == 0 {
        return 0;
    }
    let cap: u32 = if max_segments > MAX_GSO_SEGMENTS { MAX_GSO_SEGMENTS } else { max_segments };
    let avail = c.cwnd - c.bytes_in_flight;
    let pkts = avail / c.max_datagram_size;
    if pkts > cap {
        return cap;
    }
    return pkts as u32;
}
