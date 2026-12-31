#ifndef SEAGULL_SYS_H
#define SEAGULL_SYS_H

#include "sg_types.h"

/* ---- Monotonic clock (vDSO CLOCK_MONOTONIC) ---- */
uint64_t sg_now_ns(void);

/* ---- Hardware topology & Glommio-style Placement ---- */
int32_t sg_cpu_count(void);
/*
 * Compute logical CPU IDs for `shard_count` shards under `policy`:
 *   SG_PLACE_UNBOUND    -> fills -1
 *   SG_PLACE_MAX_SPREAD -> spreads across distinct physical cores & NUMA nodes first
 *   SG_PLACE_MAX_PACK   -> packs onto a single NUMA node / package first
 * Returns number of entries written (up to out_cpus.len), or -errno.
 */
int32_t sg_resolve_placement(uint32_t policy, uint32_t shard_count, sg_sl_i32 out_cpus);
/* Pin calling thread to logical CPU `cpu_id` (< 0 is a no-op). Returns 0 or -errno. */
int32_t sg_pin_thread(int32_t cpu_id);

/* ---- Signals (SIGINT / SIGTERM graceful shutdown) ---- */
/* Block SIGINT and SIGTERM on calling thread (call before spawning shard threads). */
int32_t sg_block_shutdown_signals(void);
/* Create non-blocking signalfd for SIGINT | SIGTERM. Returns fd >= 0 or -errno. */
int32_t sg_signalfd_create(void);
/* Drain pending signal info from signalfd. Returns signal number (>0), 0 if EAGAIN, or -errno. */
int32_t sg_signalfd_drain(int32_t sfd);

/* ---- Direct / async file open & metadata ---- */
/*
 * Open file for async io_uring I/O.
 * flags_mask: bit0=READ, bit1=WRITE, bit2=CREATE, bit3=TRUNC, bit4=DIRECT (O_DIRECT with fallback if fallback_buffered).
 * Returns fd >= 0 or -errno.
 */
#define SG_OPEN_READ      (1u << 0)
#define SG_OPEN_WRITE     (1u << 1)
#define SG_OPEN_CREATE    (1u << 2)
#define SG_OPEN_TRUNC     (1u << 3)
#define SG_OPEN_DIRECT    (1u << 4)
#define SG_OPEN_FALLBACK  (1u << 5)

int32_t sg_file_open(sg_csl_u8 path, uint32_t flags_mask, uint32_t mode);
int64_t sg_file_size(int32_t fd);
int32_t sg_file_truncate(int32_t fd, uint64_t len);
int32_t sg_file_unlink(sg_csl_u8 path);

/* ---- Reactor Stall Detector (Seastar-style watchdog) ---- */
uint64_t sg_stall_create(uint32_t num_shards, uint32_t threshold_ms, bool capture_backtrace);
void     sg_stall_destroy(uint64_t detector);
/* Register calling shard thread's pthread_t (optional, for SIGUSR2 backtrace). */
void     sg_stall_register_shard(uint64_t detector, uint32_t shard_id);
/* Mark turn start (busy) with cached now_ns; pass 0 when parking in io_uring_enter. */
void     sg_stall_enter_turn(uint64_t detector, uint32_t shard_id, uint64_t now_ns,
                             uint32_t active_group, uint32_t active_slot);
void     sg_stall_leave_turn(uint64_t detector, uint32_t shard_id);
uint32_t sg_stall_count(uint64_t detector, uint32_t shard_id);

#endif /* SEAGULL_SYS_H */
