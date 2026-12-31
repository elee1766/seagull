#ifndef SEAGULL_TYPES_H
#define SEAGULL_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Goose slice ABI (goose_spec.md §7.10):
 * Every T[:] / const T[:] parameter arrives in C as a 16-byte `{ T *data; int64_t len; }` struct.
 */
typedef struct { const uint8_t *data; int64_t len; } sg_csl_u8;
typedef struct { uint8_t       *data; int64_t len; } sg_sl_u8;
typedef struct { uint16_t      *data; int64_t len; } sg_sl_u16;
typedef struct { uint32_t      *data; int64_t len; } sg_sl_u32;
typedef struct { int32_t       *data; int64_t len; } sg_sl_i32;
typedef struct { uint64_t      *data; int64_t len; } sg_sl_u64;

/* Address family constants matching Goose `Addr` / `OptIp`. */
#define SG_AF_NONE 0u
#define SG_AF_V4   4u
#define SG_AF_V6   6u

/* CQE flag mirrors (stable across Goose and C). */
#define SG_CQE_F_BUFFER (1u << 0)
#define SG_CQE_F_MORE   (1u << 1)
#define SG_CQE_F_NOTIF  (1u << 3)

/* Send flags passed in Wait.Send / Wait.SendIov / Wait.SendMsg. */
#define SG_SEND_F_ZC       (1u << 0)
#define SG_SEND_F_MORE     (1u << 1)

/* Ring selector constants for multi-ring shards. */
#define SG_RING_MAIN    0u
#define SG_RING_LATENCY 1u
#define SG_RING_POLL    2u

/* Placement policy modes. */
#define SG_PLACE_UNBOUND    0u
#define SG_PLACE_FIXED      1u
#define SG_PLACE_MAX_SPREAD 2u
#define SG_PLACE_MAX_PACK   3u

/* Reactor backend selectors (Seastar-style: io_uring / linux-aio / epoll). */
#define SG_BACKEND_AUTO      0u
#define SG_BACKEND_IO_URING  1u
#define SG_BACKEND_LINUX_AIO 2u
#define SG_BACKEND_EPOLL     3u

/* TX buffer tier encoding in u16 tx_id: bit 15 = 0 (small), 1 (large). */
#define SG_TX_TIER_SMALL 0u
#define SG_TX_TIER_LARGE 1u
#define SG_TX_LARGE_BIT  0x8000u

#endif /* SEAGULL_TYPES_H */
