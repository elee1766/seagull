// Cross-shard SMP message enum (`ShardMsg..`) and N×N SPSC + alien batch helpers.
namespace seagull;
import std;
import types;
import uring;

// Decode error returned when `from_bytes<ShardMsg..[>..]>` rejects a frame (-EBADMSG).
const SMP_ERR_DECODE: i32 = -74;

// Cross-shard message enum (variable-mode `ShardMsg..`).
// Serialized and verified directly with Goose `to_bytes` / `from_bytes` — zero manual framing.
enum ShardMsg {
    Shutdown,
    AdoptFd     { fd: i32 },
    CancelTask  { slot: u32, gen: u32 },
    MetricsReq  { reply_shard: u16, req_id: u32 },
    MetricsSnap { req_id: u32, shard: u16, conns: u32, rx_in_use: u32,
                  tx_in_use: u32, stalls: u32, cqes: u64, smp_rx: u64 },
    SendBytes   { conn_id: u32, data: u8[] },
    SendDgram   { fd: i32, dst: Addr.., src: OptIp.., ecn: u8, gso_size: u16, data: u8[] },
    AppPacket   { tag: u16, conn_id: u32, data: u8[] },
}

// Serialize `batch` with `to_bytes` and push as one length-prefixed frame into the
// SPSC ring `src_shard -> dst_shard`. Empty batches are a no-op returning 0.
fn smp_send_batch(mesh: u64, src_shard: u32, dst_shard: u32,
                  batch: const ShardMsg..[>..]&, wake_now: bool) -> i32 {
    if batch.len == 0 {
        return 0;
    }
    let wire: u8[>..] = to_bytes(batch);
    return smp_push_raw(mesh, src_shard, dst_shard, wire[..], wake_now);
}

// Push a single `ShardMsg..` as a 1-element batch from `src_shard -> dst_shard`.
fn smp_send_one(mesh: u64, src_shard: u32, dst_shard: u32,
                msg: const ShardMsg..&, wake_now: bool) -> i32 {
    var batch: ShardMsg..[>..] = [];
    batch.push(copy(msg));
    return smp_send_batch(mesh, src_shard, dst_shard, batch, wake_now);
}

// Pop one framed batch from SPSC ring `src_shard -> dst_shard` into `scratch`,
// verify/decode with `from_bytes<ShardMsg..[>..]>`, and append messages to `out`.
// Returns decoded message count (> 0), 0 if ring empty, or < 0 on error.
fn smp_recv_from(mesh: u64, src_shard: u32, dst_shard: u32,
                 scratch: u8[:], out: ShardMsg..[>..]&) -> i32 {
    let n = smp_pop_from_raw(mesh, src_shard, dst_shard, scratch);
    if n <= 0 {
        return n;
    }
    let decoded, ok = from_bytes<ShardMsg..[>..]>(scratch[..n]);
    if !ok {
        return SMP_ERR_DECODE;
    }
    out.append(decoded);
    return decoded.len as i32;
}

// Drain all currently queued batches from `src_shard -> dst_shard` into `out`.
// Stops when the ring is empty or on the first error (returning the error if none decoded).
fn smp_drain_from(mesh: u64, src_shard: u32, dst_shard: u32,
                  scratch: u8[:], out: ShardMsg..[>..]&) -> i32 {
    var total: i32 = 0;
    loop {
        let rc = smp_recv_from(mesh, src_shard, dst_shard, scratch, out);
        if rc == 0 {
            return total;
        }
        if rc < 0 {
            if total > 0 {
                return total;
            }
            return rc;
        }
        total += rc;
    }
}

// Serialize `batch` with `to_bytes` and push from any non-shard thread into
// `dst_shard`'s MPSC alien ingress ring (coalescing its eventfd wakeup).
fn alien_send_batch(mesh: u64, dst_shard: u32,
                    batch: const ShardMsg..[>..]&) -> i32 {
    if batch.len == 0 {
        return 0;
    }
    let wire: u8[>..] = to_bytes(batch);
    return alien_push_raw(mesh, dst_shard, wire[..]);
}

// Push a single `ShardMsg..` from a non-shard thread into `dst_shard`'s alien ring.
fn alien_send_one(mesh: u64, dst_shard: u32, msg: const ShardMsg..&) -> i32 {
    var batch: ShardMsg..[>..] = [];
    batch.push(copy(msg));
    return alien_send_batch(mesh, dst_shard, batch);
}

// Pop one framed batch from `dst_shard`'s MPSC alien ingress ring into `scratch`,
// verify/decode with `from_bytes<ShardMsg..[>..]>`, and append messages to `out`.
// Returns decoded message count (> 0), 0 if empty, or < 0 on error.
fn alien_recv(mesh: u64, dst_shard: u32,
              scratch: u8[:], out: ShardMsg..[>..]&) -> i32 {
    let n = alien_pop_raw(mesh, dst_shard, scratch);
    if n <= 0 {
        return n;
    }
    let decoded, ok = from_bytes<ShardMsg..[>..]>(scratch[..n]);
    if !ok {
        return SMP_ERR_DECODE;
    }
    out.append(decoded);
    return decoded.len as i32;
}

// Drain all queued batches from `dst_shard`'s MPSC alien ingress ring into `out`.
fn alien_drain(mesh: u64, dst_shard: u32,
               scratch: u8[:], out: ShardMsg..[>..]&) -> i32 {
    var total: i32 = 0;
    loop {
        let rc = alien_recv(mesh, dst_shard, scratch, out);
        if rc == 0 {
            return total;
        }
        if rc < 0 {
            if total > 0 {
                return total;
            }
            return rc;
        }
        total += rc;
    }
}

// Drain all inbound peer SPSC rings (`0..num_shards`) and the alien ring for `dst_shard`.
fn smp_drain_all(mesh: u64, dst_shard: u32, num_shards: u32,
                 scratch: u8[:], out: ShardMsg..[>..]&) -> i32 {
    var total: i32 = 0;
    for src in num_shards {
        let rc = smp_drain_from(mesh, src, dst_shard, scratch, out);
        if rc < 0 {
            if total > 0 {
                return total;
            }
            return rc;
        }
        total += rc;
    }
    let arc = alien_drain(mesh, dst_shard, scratch, out);
    if arc < 0 {
        if total > 0 {
            return total;
        }
        return arc;
    }
    return total + arc;
}
