#ifndef SEAGULL_SMP_H
#define SEAGULL_SMP_H

#include "sg_types.h"

/*
 * Lock-free N x N SPSC SMP mesh + per-shard MPSC `alien` ingress ring
 * + atomic `sleeping` flag eventfd coalescing (Seastar model).
 *
 * Each SPSC ring carries length-prefixed byte frames (`[u32 len][bytes]`),
 * designed to transport Goose `to_bytes(batch)` / `from_bytes<ShardMsg..[>..]>` directly.
 */

/* Create an SMP mesh for `num_shards` shards. `ring_bytes` must be power of two (min 4096). */
uint64_t sg_smp_create(uint32_t num_shards, uint32_t ring_bytes);
void     sg_smp_destroy(uint64_t mesh);

/* Return shard's eventfd (for polling in io_uring). */
int32_t  sg_smp_eventfd(uint64_t mesh, uint32_t shard_id);
/* Drain shard's eventfd counter (non-blocking). Returns 0 or -errno. */
int32_t  sg_smp_drain_eventfd(uint64_t mesh, uint32_t shard_id);

/*
 * Push one variable-length framed message from `src_shard` -> `dst_shard`.
 * Does NOT wake `dst_shard` until `sg_smp_flush(mesh, src_shard, dst_shard)` (for batching),
 * or use `wake_now = true` to wake immediately if `dst_shard` is sleeping.
 * Returns 0 on success, -EAGAIN if ring full, -EINVAL if payload too large.
 */
int32_t  sg_smp_push(uint64_t mesh, uint32_t src_shard, uint32_t dst_shard,
                     sg_csl_u8 payload, bool wake_now);

/*
 * Coalesced wakeup: checks dst's atomic `sleeping` flag; writes eventfd ONLY if
 * dst is sleeping (atomic_exchange(&dst->sleeping, 0) == 1).
 * Returns 1 if eventfd was written, 0 if coalesced/avoided, or -errno.
 */
int32_t  sg_smp_wake(uint64_t mesh, uint32_t dst_shard);

/*
 * Mark `shard_id` as sleeping (seq_cst store) and immediately check if any inbound
 * SPSC ring or alien ring has unread bytes.
 * Returns true if safe to sleep in io_uring_enter (still sleeping=1),
 * or false if messages arrived (resets sleeping=0; caller must drain instead of sleeping).
 */
bool     sg_smp_prepare_sleep(uint64_t mesh, uint32_t shard_id);
/* Explicitly clear sleeping=0 after waking from io_uring_enter. */
void     sg_smp_mark_awake(uint64_t mesh, uint32_t shard_id);

/*
 * Check without copying whether shard `dst_shard` has any pending messages
 * (across all peer SPSC rings or its alien ring).
 */
bool     sg_smp_has_pending(uint64_t mesh, uint32_t dst_shard);

/*
 * Pop the next framed message from peer `src_shard` -> `dst_shard` into `dst_buf`.
 * Returns:
 *   > 0 : byte length written into `dst_buf`
 *     0 : ring empty
 *  -EMSGSIZE : message larger than `dst_buf.len` (message remains in ring)
 */
int32_t  sg_smp_pop_from(uint64_t mesh, uint32_t src_shard, uint32_t dst_shard, sg_sl_u8 dst_buf);

/*
 * Seastar `alien` bridge: thread-safe MPSC push from ANY non-shard OS thread
 * into `dst_shard`, automatically coalescing the eventfd wakeup.
 */
int32_t  sg_alien_push(uint64_t mesh, uint32_t dst_shard, sg_csl_u8 payload);
int32_t  sg_alien_pop(uint64_t mesh, uint32_t dst_shard, sg_sl_u8 dst_buf);

/* Metrics accessors (lockless per-shard stats). */
uint64_t sg_smp_wakes_issued(uint64_t mesh, uint32_t shard_id);
uint64_t sg_smp_wakes_avoided(uint64_t mesh, uint32_t shard_id);

#endif /* SEAGULL_SMP_H */
