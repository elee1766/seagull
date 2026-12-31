# Seagull

A **Seastar & Glommio-inspired**, thread-per-core `io_uring` runtime and modular L4 transport library for [Goose](https://github.com/aardappel/goose) with zero external dependencies.

## Usage

Anchor on `seagull` and pull only the L4/storage submodules you need via dotted imports:

```goose
import seagull from "elee1766/seagull@main";
import seagull.tcp;   // namespace seagull_tcp (opt-in)
import seagull.udp;   // namespace seagull_udp (opt-in)
import seagull.quic;  // namespace seagull_quic (opt-in)
import seagull.disk;  // namespace seagull_disk (opt-in)
```

## Submodules

| Import | Namespace | Role |
|---|---|---|
| `seagull` | `seagull` | Core thread-per-core async runtime with pluggable Seastar-style Linux backends (**`io_uring`** default, **`linux-aio`** via `SYS_io_submit`/`IOCB_CMD_POLL`, and **`epoll`** + async disk pool, selectable via `ReactorConfig.backend` or `SEAGULL_BACKEND=io_uring\|linux-aio\|epoll\|auto`): multi-ring shards (`main_ring` + `latency_ring` + opt-in `poll_ring`), `PBUF_RING`, two-tier TX/DMA slabs, `FIXED_FILES`, N×N lock-free SPSC SMP mesh (`ShardMsg..` via `to_bytes`/`from_bytes`), `alien` bridge, CFS `SchedGroup`s + `Latency` budgets, hierarchical timer wheel, `Gate`/`Semaphore`/`Channel`, `memory_reclaimer`, `signalfd` drain, metrics, Stall Detector. |
| `seagull.tcp` | `seagull_tcp` | L4 TCP: dual-stack listeners (`SO_REUSEPORT`, `TCP_NODELAY`, `TCP_FASTOPEN`), direct fixed-file accept, `PBUF_RING` recv, `SendIov` + `MSG_MORE` + `SEND_ZC`, `IORING_OP_SPLICE` zero-copy file→socket streaming, outbound connect, and sans-I/O `StreamBuf` framing over `slice_pool<u8>`. |
| `seagull.udp` | `seagull_udp` | L4 UDP: dual-stack `RECVMSG`/`SENDMSG` (`io_uring_recvmsg_out` + `DgramMeta`), `UDP_GSO`, `UDP_GRO`, ECN, `PKTINFO`, `IP_PMTUDISC_PROBE` (DF/PMTUD), `SO_REUSEPORT`, and `SO_ATTACH_REUSEPORT_CBPF` shard steering. |
| `seagull.quic` | `seagull_quic` | L4 QUIC wire/recovery/transport (RFC 9000) layered on `seagull` + `seagull.udp` (loss/congestion control, PTO/pacing on the timer wheel, GSO/GRO, CID-steered connection migration). |
| `seagull.disk` | `seagull_disk` | Async `O_DIRECT` storage: `DmaFile` / `DmaBuffer`, `DmaStreamReader`, coalescing `DmaStreamWriter`, zero-copy `to_bytes`/`from_bytes` persistence, and dual-cost `fair_queue` disk I/O scheduler. |

L7 protocols (HTTP/1.1–3, DNS, TLS 1.3, QUIC+H3 via `goose-wing`, etc.) live in separate repositories such as [elee1766/seagull-wing](https://github.com/elee1766/seagull-wing).

## Build & Test

Requires Goose `v2026.7+` and Linux `io_uring`:

```sh
make test-sandbox  # check + build + run non-io_uring tests
make test-host     # run live io_uring reactor, shard, TCP, UDP, QUIC, disk, and example suites
```

See [DESIGN.md](DESIGN.md) for the complete architecture, Goose memory-model conventions, and C FFI contract.
