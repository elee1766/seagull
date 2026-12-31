# Seagull

A **Seastar & Glommio-inspired**, thread-per-core `io_uring` runtime and modular L4 transport workspace for [Goose](https://github.com/aardappel/goose).

## Packages

| Package | Path | Role |
|---|---|---|
| **`seagull`** | [packages/seagull](packages/seagull) | Core thread-per-core `io_uring` runtime: multi-ring shards (`main_ring` + `latency_ring` + opt-in `poll_ring`), `PBUF_RING`, two-tier TX/DMA slabs, `FIXED_FILES`, N×N lock-free SPSC SMP mesh (`ShardMsg..` via `to_bytes`/`from_bytes`), `alien` bridge, CFS `SchedGroup`s + `Latency` budgets, `Stage<T>`, hierarchical timer wheel, `Gate`/`Semaphore`/`Channel`, `memory_reclaimer`, `signalfd` drain, metrics, Stall Detector. |
| **`seagull_tcp`** | [packages/seagull_tcp](packages/seagull_tcp) | Separate L4 TCP package: dual-stack listeners (`SO_REUSEPORT`, `TCP_NODELAY`, `TCP_FASTOPEN`), direct fixed-file accept, `PBUF_RING` recv, `SendIov` + `MSG_MORE` + `SEND_ZC`, `IORING_OP_SPLICE` zero-copy file→socket streaming, outbound connect, and sans-I/O `StreamBuf` framing over `slice_pool<u8>`. |
| **`seagull_udp`** | [packages/seagull_udp](packages/seagull_udp) | Separate L4 UDP package: dual-stack `RECVMSG`/`SENDMSG` (`io_uring_recvmsg_out` + `DgramMeta`), `UDP_GSO`, `UDP_GRO`, ECN, `PKTINFO`, `IP_PMTUDISC_PROBE` (DF/PMTUD), `SO_REUSEPORT`, and `SO_ATTACH_REUSEPORT_CBPF` shard steering. |
| **`seagull_quic`** | [packages/seagull_quic](packages/seagull_quic) | Separate L4 QUIC package (RFC 9000) layered on `seagull` + `seagull_udp` (streams, loss/congestion control, PTO/pacing on the timer wheel, GSO/GRO, CID-steered connection migration). |
| **`seagull_disk`** | [packages/seagull_disk](packages/seagull_disk) | Separate async `O_DIRECT` storage package: `DmaFile` / `DmaBuffer`, pipelined `read_ahead` `DmaStreamReader`, coalescing `DmaStreamWriter`, zero-copy `bytes_of`/`from_bytes` persistence, and dual-cost `fair_queue` disk I/O scheduler. |

L7 protocols (HTTP/1.1–3, DNS, Minecraft, etc.) live in separate repositories built on top of `seagull_tcp`, `seagull_udp`, `seagull_quic`, and `seagull_disk`.

See [DESIGN.md](DESIGN.md) for the complete architecture, Goose memory-model conventions, C FFI contract, and phased roadmap.
