# Seagull — Comprehensive Design & API Specification

**Seagull** is a Seastar-inspired, thread-per-core `io_uring` systems and networking runtime built as a native package for the [Goose](https://github.com/aardappel/goose) programming language.

It targets high-throughput, low-tail-latency servers, proxies, and storage-backed engines—spanning **HTTP/HTML/JSON/media web servers**, **QUIC/HTTP/3 transports**, and **multi-version Minecraft servers/translators**—where per-connection memory, zero-allocation packet/payload pipelines, zero-copy file/image streaming, fair CPU/disk scheduling, and sub-millisecond p99 latency matter.

---

## Table of Contents

1. [Goals, Principles, and Non-Goals](#1-goals-principles-and-non-goals)
2. [Seastar & Glommio Techniques + Goose Memory Model](#2-seastar--glommio-techniques--goose-memory-model)
3. [Shard Topology, Placement & Multi-Ring Reactor Architecture](#3-shard-topology-placement--multi-ring-reactor-architecture)
4. [Memory, Buffer Rings, Fixed Files, `linear` Ownership & Reclaimers](#4-memory-buffer-rings-fixed-files-linear-ownership--reclaimers)
5. [Lock-Free N×N SMP Mesh, `alien` Bridge & Variable-Mode Enums](#5-lock-free-nn-smp-mesh-alien-bridge--variable-mode-enums)
6. [CPU Scheduling: `SchedGroup`, `Latency` Budgets, `execution_stage`, Polling & Stall Detector](#6-cpu-scheduling-schedgroup-latency-budgets-execution_stage-polling--stall-detector)
7. [Userspace Hierarchical Timer Wheel & Cached Clock](#7-userspace-hierarchical-timer-wheel--cached-clock)
8. [Coroutine ↔ Reactor Protocol (`Wait`, `Event`, Helpers)](#8-coroutine--reactor-protocol-wait-event-helpers)
9. [Cooperative Concurrency Primitives (`Gate`, `Semaphore`, `Channel`)](#9-cooperative-concurrency-primitives-gate-semaphore-channel)
10. [TCP, QUIC-Grade UDP, NAPI Polling & Scatter-Gather Networking](#10-tcp-quic-grade-udp-napi-polling--scatter-gather-networking)
11. [Async `DmaFile` (`O_DIRECT`), Pipelined Streams & `fair_queue` Disk Scheduler](#11-async-dmafile-o_direct-pipelined-streams--fair_queue-disk-scheduler)
12. [Workspace Package Boundaries & L7 Layering Contract](#12-workspace-package-boundaries--l7-layering-contract)
13. [Graceful Shutdown (`signalfd`), Observability & Flight Recorder](#13-graceful-shutdown-signalfd-observability--flight-recorder)
14. [C Shim Specification (`src/sg_*.c`)](#14-c-shim-specification-srcsg_c)
15. [Repository Layout & Phased Implementation Roadmap](#15-repository-layout--phased-implementation-roadmap)
16. [Open Design Decisions](#16-open-design-decisions)

---

## 1. Goals, Principles, and Non-Goals

### Goals
- **True Seastar execution model on Goose:** One CPU-pinned, NUMA-local OS thread (`thread_fn`) per shard; zero locks, zero cross-core cache bouncing, and zero heap allocations on the hot path.
- **Linux `io_uring` first, zero external C dependencies:** Raw `syscall(SYS_io_uring_*)` over `<linux/io_uring.h>` in a modular C shim compiled automatically via `seagull.build`. Target: Linux 6.1+ (verified on 6.12).
- **Complete I/O coverage:** Dual-stack IPv4/IPv6 TCP, QUIC-grade UDP (`RECVMSG`/`SENDMSG`, `UDP_GSO`, `UDP_GRO`, ECN, `PKTINFO`, DF/PMTUD, CID-steered `SO_REUSEPORT`), and async `O_DIRECT` / buffered disk I/O.
- **Production-grade latency protection:** Seastar's CFS-style `SchedGroup`s, `task_quota` preemption, userspace timer wheel, disk I/O priority classes, adaptive spin-poll vs sleep, and a **Reactor Stall Detector**.
- **Idiomatic Goose:** Stackless `coro fn` handlers, `linear` handle safety (compile-time leak/double-free prevention), and **variable-mode enums (`Enum..`)** everywhere Goose supports them (`Addr..`, `OptIp..`, `ShardMsg..`, `TraceEvent..`).
- **Strict FFI soundness (Goose spec §7.10):** C never retains borrowed Goose pointers across `extern fn` calls; all kernel-pinned rings, buffers, `iovec`s, and `msghdr`s live in C-owned `mmap` arenas referenced by compact handles.
- **Clean backend boundary:** Keep the C shim surface narrow enough that an `epoll` fallback can slot underneath later if needed for older kernels or restricted sandboxes.

### Non-Goals (v1)
- M:N work-stealing task migration across cores (antithetical to Seastar and Goose's share-nothing threads).
- **L7 / application protocols inside this repository:** HTTP/HTML/JSON/static servers, DNS resolvers, and Minecraft protocol/world engines live in **separate repositories** built on top of `seagull_tcp`, `seagull_udp`, `seagull_quic`, and `seagull_disk`. This workspace strictly contains `seagull` core plus its separate importable L4 transport and async disk packages.
- Userspace DPDK TCP/IP stack (Linux 6.12 `io_uring` + `PBUF_RING` + `UDP_GSO`/`GRO` + `FIXED_FILES` + `SEND_ZC` + `SPLICE` gets close to kernel-bypass efficiency without owning ARP/routing/NIC drivers).

---

## 2. Seastar & Glommio Techniques + Goose Memory Model

### 2.1 Seastar & Glommio Techniques Mapped to Goose

| Origin & Technique | Why It Matters | How Seagull Implements It in Goose + `io_uring` |
|---|---|---|
| **Seastar + Glommio:** Hardware-aware `Placement` (`CpuSet`, NUMA, SMT) + asymmetric shards | Avoids putting shards on sibling hyperthreads or splitting SMP traffic across NUMA sockets; keeps compute shards free of kernel IRQ pollution. | Reads `/sys/devices/system/cpu` topology in `sg_sys.c` (`Placement.Unbound`, `Fixed`, `MaxSpread`, `MaxPack`), pins via `sched_setaffinity` *before* `io_uring_setup` & `mmap`; supports optional dedicated I/O vs compute shard roles. |
| **Glommio:** Multi-ring per shard (`main_ring` + `latency_ring` + opt-in `poll_ring`) | Prevents bulk network/disk floods from delaying latency-critical ops on the same core; enables interrupt-free NVMe polling. | `main_ring` handles general net/disk; `latency_ring` serves `Latency.Matters` ops, its fd is polled by `main_ring` when parked, and `need_preempt()` checks its CQ head in **1 atomic load**; opt-in `poll_ring` uses `IORING_SETUP_IOPOLL` for NVMe `O_DIRECT`. |
| **Glommio + Seastar:** `SchedGroup` shares + `Latency.Matters(budget_us)` + dynamic `preempt_timer` | Bounds tail latency when interactive tasks are runnable while letting bulk tasks run longer quanta when alone. | Fixed `SchedGroup[16]` (`u8 in groups`) with `shares`, `vruntime`, and `Latency` enum; effective `task_quota` shrinks to `min(budget_us)` of runnable groups; `need_preempt()` checks `latency_ring` CQ + cached preemption flag with zero syscalls. |
| **Seastar:** `execution_stage` I-cache / SIMD batching | Running 200 packets through one stage at a time keeps L1 I-cache hot and unlocks vectorization. | Per-stage flat Goose batch buffers (`Stage<T>[>..]`) flushed per turn—pairs directly with Goose's ISPC-grade `simd for` (crypto, framing, chunk block-state remapping). |
| **Seastar:** N×N `smp_message_queue` + `sleeping`-flag `eventfd` coalescing | Lock-free directed shard messaging with zero wakeup syscalls under load and 0% CPU when idle. | Cache-line-padded (`alignas(64)`) SPSC byte rings per `(src, dst)` shard carrying Goose `to_bytes`/`from_bytes` `ShardMsg..[>..]` batches; writes `eventfd` only when `atomic_exchange(&dst->sleeping, 0) == 1`. |
| **Seastar:** `alien` thread bridge | Lets blocking C libs (HTTPS auth, `getaddrinfo`, admin DBs) talk to shards without ever blocking a reactor core. | Per-shard MPSC `alien` ingress ring in `sg_smp.c` using the exact same `sleeping`-flag + `eventfd` wakeup, delivering flat `ShardMsg..` payloads into the target shard. |
| **Seastar:** `memory_reclaimer` backpressure hooks | Fixed-budget arenas have no OS page-cache/GC fallback; caches must evict cleanly before exhaustion. | Per-shard priority-ordered reclaimer flags triggered when RX/TX/Disk slabs or Goose pool budgets cross high-water marks (e.g. 85%), evicting cached chunks/compacting `slice_pool`s proactively. |
| **Seastar + Glommio:** `DmaFile` (`O_DIRECT`), `read_ahead` streams & dual-cost `fair_queue` | Predictable NVMe latency without page-cache writeback spikes; accounts for both IOPS and bandwidth (and write amplification). | 4 KiB-aligned `DmaBuffer` slab, pipelined `DmaStreamReader` (configurable `read_ahead` depth) & coalescing `DmaStreamWriter`, throttled by a `fair_queue` charging `iops_cost + (bytes >> 12) * rw_weight`. |
| **Linux 6.12 `io_uring`:** `SINGLE_ISSUER \| DEFER_TASKRUN`, `FIXED_FILES`, `PBUF_RING`, `REGISTER_NAPI`, `SEND_ZC` | Zero kernel `task_work` IPIs, zero `fget`/`fput` atomics, 0 B idle RX memory, integrated network NAPI polling, and zero-copy large sends. | Enabled directly in `sg_uring.c` with zero external libraries; `IORING_REGISTER_NAPI` opt-in for ultra-low-latency networking cores instead of wasteful `SQPOLL`. |
| **Seastar:** Hierarchical Timer Wheel + Stall Detector + `Gate` / `Semaphore` | O(1) timers for 100k+ conns/QUIC PTOs, instant stall diagnosis, safe zero-UAF teardown & backpressure. | 4×64 wheel linked via 4-byte base-relative pool refs (`checkfree fn`), watchdog thread + opt-in `SIGUSR2` `backtrace()`, pure-Goose `Gate`/`Semaphore`/`Channel` wired into `Wait`/`Event`. |

### 2.2 Goose Memory Model Superpowers Used Throughout Seagull

Instead of writing C-style integer tables in Goose, Seagull leans directly into Goose's unique compile-time memory model for both cleaner code and measurably faster codegen:

1. **Index Types (`u32 in pool`) + `checkfree fn` on All Hot Reactor Paths:**
   - Core tables are declared as namespace-scoped shard globals (`tasks: Task[>..]`, `groups: SchedGroup[16]`, `conns: slot_pool<Conn>`, `timers: slot_pool<TimerEntry>`, `sems: slot_pool<Sem>`, `gates: slot_pool<Gate>`). Each `thread_fn` shard automatically gets its own thread-local copy, and 1-dot paths unlock Goose's index types (`u32 in tasks`, `u8 in groups`, `u32 in conns.items`).
   - Hot dispatch functions (`dispatch_cqe`, `timer_tick`, `timer_arm`, `timer_cancel`, `sched_pick`, `sem_wake`, `on_wait`) are annotated **`checkfree fn`**: the compiler **rejects the build if any bounds check remains**. External CQE `slot_idx` is validated exactly once at the C→Goose boundary.
2. **4-Byte Base-Relative Pool References (`T&<u32 in pool.items>?`) for Intrusive Lists:**
   - Goose's benchmarks (`relative_references.md` §2) show base-relative pool links are **1.41× faster** on relink-heavy intrusive lists (like a timer wheel or LRU) than self-relative links, because `base` stays loop-invariant in a register (`base + off - 1`).
   - Our 4×64 hierarchical timer wheel and `Semaphore`/`Channel` waiter lists use `TimerEntry&<u32 in timers.items>?` and `Waiter&<u32 in waiters.items>?`—4 bytes per link, direct field access, zero `-1` sentinel bugs, zero bounds checks.
3. **Zero-Boilerplate `to_bytes` / `bytes_of` / `from_bytes` for SMP & On-Disk Data:**
   - Goose data is already its own contiguous little-endian serialized form (`serialization.md`).
   - Cross-shard batches are simply `var out: ShardMsg..[>..] = [];` flushed in one shot via `to_bytes(out)` into the lock-free SPSC ring and verified back on the receiving shard via `from_bytes<ShardMsg..[>..]>(slice)`—zero hand-written serialization code (verified live: 4 mixed control + TCP + QUIC datagram messages pack into 39 raw bytes / 40 framed bytes!).
   - Downstream applications (like Minecraft worlds) get the same superpower for disk I/O: a self-relative `NbtNode..[>..]` or chunk arena writes straight to `O_DIRECT` via `bytes_of` and loads back via `from_bytes` with zero pointer fixup!
4. **Goose `slice_pool<u8>` with `linear u8[:]` for Zero-Idle-Cost TCP Framing Residuals:**
   - Instead of putting a `u8[..4096]` fixed array inside every `Conn` (which wastes 400 MiB across 100k idle connections), `Conn` parks a **`linear u8[:]?`** allocated from the shard's `slice_pool<u8>` (`take_slice` / `take_copy` / `resize` / `release`).
   - Idle connections hold `null` (**0 bytes**); a connection mid-packet with split VarInt/header bytes claims only the exact leftover bytes from the coalescing `slice_pool<u8>` and is statically guaranteed to release it on packet completion or `conns.release(c)`.
5. **Between-Yield Bump Data Stacks (1-Instruction Scratch Teardown):**
   - Between any two `yield`s, a handler opens an inner block `{ var pkt: McPacket.. = decode(...); encode_reply(pkt, tx_id); }`. Goose allocates variable-size decoded packets/NBT trees on a bump-pointer data stack and frees the entire block in **one stack-pointer store** before the next `yield`.
6. **Case Functions (`fn on_wait(w: Wait.Recv, ...)`) + `yield ... as (...)` Narrowing:**
   - Reactor dispatch splits cleanly across per-variant case functions (`on_wait(w, task_id)`) instead of one giant monolithic `match`, while helper coroutines narrow resume variants with `yield ... as (...)` so invalid scheduler events abort at the exact `resume` site with zero dead arms.
7. **ISPC-Grade `simd for` on Batch Loops:**
   - Goose's SPMD `simd for` compiles arbitrary control-flow loops into AVX2/AVX-512 lanes automatically—used for CQE batch `user_data` unpacking/filtering and directly available to protocol/chunk layers (e.g. canonical→version block-state ID remapping).

---

## 3. Shard Topology, Placement & Multi-Ring Reactor Architecture

### 3.1 Hardware Topology & `Placement` Policies (Glommio-Style)
Naively pinning shard `i` to logical CPU `i` can place two shards on sibling hyperthreads of the same physical core or scatter an SMP mesh across NUMA sockets. At startup, `sg_sys.c` reads `/sys/devices/system/cpu/cpu*/topology/{core_id,physical_package_id}` and NUMA node maps to resolve a `Placement`:

```goose
enum Placement {
    Unbound,                       // Dev/laptops: OS schedules freely
    Fixed     { cpus: u16[] },     // Explicit logical CPU list (variable-mode)
    MaxSpread { count: u16 },      // Spread across distinct physical cores & NUMA nodes first
    MaxPack   { count: u16 },      // Pack onto one NUMA node / L3 cache domain to minimize SMP hops
}

enum ShardRole {
    Symmetric,                     // Handles network + disk + app compute (default)
    NetIo,                         // Dedicated networking/TLS/framing shard (asymmetric mode)
    Compute,                       // Dedicated world/app shard (zero kernel IRQ/socket cache pollution)
}
```

Each shard thread calls `sched_setaffinity` **before** `io_uring_setup`, `mmap`, and touching its Goose pools so Linux first-touch allocation keeps every ring, buffer slab, and Goose data stack NUMA-local.

### 3.2 Multi-Ring Per Shard (`main_ring` + `latency_ring` + opt-in `poll_ring`)
Following Glommio's multi-ring design, each shard can run up to three lockless `io_uring` instances sharing the same thread (`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`):

1. **`main_ring` (always present):** General TCP/UDP sockets, buffered/bulk disk I/O, `eventfd`, `signalfd`, and sleep/parking (`io_uring_enter`).
2. **`latency_ring` (enabled when any `SchedGroup` declares `Latency.Matters`):**
   - Dedicated to high-priority latency-sensitive I/O (control packets, hot chunk loads, WAL syncs) so bulk submissions on `main_ring` never head-of-line block them.
   - Its ring fd is registered with `IORING_OP_POLL_ADD` on `main_ring` right before parking—so any completion on `latency_ring` immediately wakes a sleeping shard without busy-polling.
   - During execution of bulk tasks, `need_preempt()` checks `latency_ring`'s CQ head/tail directly in userspace (**1 atomic load, zero syscalls!**) to preempt immediately when high-priority I/O lands.
3. **`poll_ring` (opt-in, `IORING_SETUP_IOPOLL`):**
   - Dedicated interrupt-free polling ring for NVMe `O_DIRECT` reads/writes on storage-heavy shards—polled explicitly on each reactor turn without kernel IRQ overhead.

*(Note: we intentionally avoid `IORING_SETUP_SQPOLL` by default because its kernel poller thread steals cores and breaks thread-per-core isolation; on Linux 6.12, `SINGLE_ISSUER | DEFER_TASKRUN` + batched `io_uring_enter` + opt-in `IORING_REGISTER_NAPI` gives cleaner tail latency.)*

### 3.3 Shard Layout & Reactor Loop (`poll_once`)
Each shard is an independent Goose `thread_fn` program instance with its own private copy of module globals:

```
                  TCP SO_REUSEPORT  /  UDP SO_REUSEPORT (+ optional QUIC CID BPF)
                                          │
              ┌───────────────────────────┼───────────────────────────┐
              ▼                           ▼                           ▼
     ┌─────────────────┐         ┌─────────────────┐         ┌─────────────────┐
     │  Shard 0 (Core) │         │  Shard 1 (Core) │         │  Shard N (Core) │
     │  thread_fn      │         │  thread_fn      │         │  thread_fn      │
     ├─────────────────┤         ├─────────────────┤         ├─────────────────┤
     │ Goose State:    │         │ Goose State:    │         │ Goose State:    │
     │  SchedGroups    │         │  SchedGroups    │         │  SchedGroups    │
     │  ExecStages     │         │  ExecStages     │         │  ExecStages     │
     │  TimerWheel     │         │  TimerWheel     │         │  TimerWheel     │
     │  slot_pool<Conn>│         │  slot_pool<Conn>│         │  slot_pool<Conn>│
     │  slice_pool<u8> │         │  slice_pool<u8> │         │  slice_pool<u8> │
     │  Gates / Sems   │         │  Gates / Sems   │         │  Gates / Sems   │
     │  FairDiskQueue  │         │  FairDiskQueue  │         │  FairDiskQueue  │
     │  Reclaimers     │         │  Reclaimers     │         │  Reclaimers     │
     ├─────────────────┤         ├─────────────────┤         ├─────────────────┤
     │ C Shard Core:   │         │ C Shard Core:   │         │ C Shard Core:   │
     │  main_ring      │         │  main_ring      │         │  main_ring      │
     │  latency_ring   │         │  latency_ring   │         │  latency_ring   │
     │  [poll_ring]    │         │  [poll_ring]    │         │  [poll_ring]    │
     │  FIXED_FILES    │         │  FIXED_FILES    │         │  FIXED_FILES    │
     │  PBUF_RING (RX) │         │  PBUF_RING (RX) │         │  PBUF_RING (RX) │
     │  TX/DMA Slabs   │         │  TX/DMA Slabs   │         │  TX/DMA Slabs   │
     │  eventfd        │         │  eventfd        │         │  eventfd        │
     └────────┬────────┘         └────────┬────────┘         └────────┬────────┘
              │                           │                           │
              └────────► N×N Lock-Free SPSC SMP Mesh + `alien` ◄──────┘
                         (packed `ShardMsg..` + atomic `sleeping` flag)
```

### One Reactor Iteration (`poll_once`)
```
1. Refresh cached shard clock `now_ns` (single vDSO clock_gettime).
2. Update Stall Detector heartbeat (`turn_start_ns = now_ns`).
3. Reap CQEs non-blocking in priority order:
   a. `latency_ring` first (high-priority completions wake `Latency.Matters` tasks immediately).
   b. `poll_ring` (if IOPOLL NVMe enabled).
   c. `main_ring` (bulk net/disk, `WAKE` eventfd, `SIGNAL` signalfd).
   - Unpack `user_data` -> (gen: u32, kind: u8, slot: u24); discard stale `gen` (always recycle `rx_id` / `CQE_F_NOTIF` `tx_id`!).
4. Drain inbound SMP SPSC rings + `alien` MPSC ingress ring -> decode `ShardMsg..[>..]` via `from_bytes`.
5. Advance hierarchical `TimerWheel` to `now_ns` -> fire expired timers & cancel timed-out ops.
6. Run ready tasks via CFS `SchedGroup` selection (respecting dynamic `min(budget_us)` quota):
   - Flush any queued `execution_stage` batches at stage boundaries for I-cache & `simd for` locality.
   - Break early if `latency_ring` CQ becomes non-empty or quota expires!
7. Run `memory_reclaimer` pass if any slab (RX/TX/DMA) or pool crossed its high-water mark (e.g. 85%).
8. Dispatch queued `DmaFile` ops via dual-cost `fair_queue` (IOPS + bandwidth) to `latency_ring`/`poll_ring`/`main_ring`.
9. Flush outbound SMP `ShardMsg..[>..]` batches (`to_bytes` -> SPSC push; poke `dst.eventfd` only if `dst.sleeping == 1`).
10. Flush queued SQEs across active rings.
11. Sleep / Spin decision:
    - If ready tasks or `latency_ring` CQEs remain: loop immediately (zero syscalls!).
    - Else if `spin_budget_us > 0` and idle < `spin_budget_us`: spin-poll CQs + SMP rings (`cpu_relax`).
    - Else: ensure `latency_ring` fd is polled on `main_ring`, arm one `ext_arg` timeout for `timers.next_deadline_ns()`,
      set `sleeping = 1` (`seq_cst`), re-check SMP + `alien` rings, clear Stall Detector (`turn_start_ns = 0`),
      and park in `main_ring` `io_uring_enter(min_complete = 1)`.
```

---

## 4. Memory, Buffer Rings, Fixed Files, `linear` Ownership & Reclaimers

### 4.1 Strict FFI Soundness (Goose Spec §7.10)
Goose forbids C `extern fn`s from retaining pointers to borrowed Goose memory after returning. Because `io_uring` keeps buffer, `msghdr`, `iovec`, and `sockaddr` pointers pinned in the kernel until CQE delivery, **all in-flight kernel objects live in C-owned `mmap` arenas** allocated per shard after CPU pinning:

1. **RX Provided Buffer Ring (`IORING_REGISTER_PBUF_RING`):**
   - Power-of-two ring of `K` buffers (configurable per shard; e.g. `1024 × 16 KiB` for TCP-heavy shards or `512 × 64 KiB` when `UDP_GRO` is enabled).
   - Used by both TCP `IORING_OP_RECV` and UDP `IORING_OP_RECVMSG` with `IOSQE_BUFFER_SELECT`.
   - **Idle connections hold 0 bytes of RX buffer memory.** The kernel selects a buffer only on arrival and returns `(bid, len)` in the CQE.
   - Supports multishot (`IORING_RECV_MULTISHOT`) so one SQE streams completions until `IORING_CQE_F_MORE` clears.

2. **Two-Tier Fixed TX Buffer Slabs (`IORING_REGISTER_BUFFERS`) + Scatter-Gather Descriptors:**
   - **Small TX slab:** e.g. `2048 × 4 KiB` (8 MiB/shard) — handles keep-alives, movement, chat, QUIC ACKs, headers.
   - **Large TX slab:** e.g. `256 × 64 KiB` (16 MiB/shard) — handles encoded Minecraft chunks, large packet batches, and `UDP_GSO` bursts.
   - Every TX slot `tx_id` (encoding tier bit + slot index in `u16`) pairs with a C-side `struct sg_tx_desc` holding pinned `struct msghdr`, `struct iovec[8]`, `struct sockaddr_storage`, and 128-byte `cmsg` buffer (`UDP_SEGMENT`, `IP_TOS`/`IPV6_TCLASS`, `PKTINFO`).
   - **Zero-copy send (`IORING_OP_SEND_ZC` / `IORING_OP_SENDMSG_ZC`):** Opt-in for large buffers (`>= 8 KiB` or `gso_size > 0`). C keeps `tx_id` refcounted until *both* the send completion CQE and the `IORING_CQE_F_NOTIF` CQE arrive before returning `tx_id` to the freelist.

3. **Aligned Disk I/O Slab (`O_DIRECT`):**
   - Dedicated 4 KiB page-aligned `mmap` slab (e.g. `256 × 64 KiB` = 16 MiB/shard) registered alongside TX slabs for zero-copy `O_DIRECT` chunk/region reads and writes without page-cache pollution.

4. **Fixed File Table (`IORING_REGISTER_FILES`):**
   - Each shard registers a sparse fixed-file table (default `16,384` or `65,536` slots) initialized to `-1`.
   - Accepted TCP sockets can be installed straight into a free fixed-file slot via direct accept (`file_index`), and UDP/file fds are registered once via `IORING_REGISTER_FILES_UPDATE`.
   - Every subsequent `RECV`/`SEND`/`RECVMSG`/`SENDMSG`/`READ`/`WRITE`/`CLOSE` sets `IOSQE_FIXED_FILE`, eliminating kernel file-table atomic refcounting on every packet!

### 4.2 Static Leak Prevention with Goose `linear` Handles & `slice_pool<u8>`
Following Goose's blessed Design A pattern (`ownership.md` §5.2, `test/coroutines/coro_task_table.goose`):
- Shard-local pools are namespace-scoped globals (`conns: slot_pool<Conn>`, `rx_tail: slice_pool<u8>`, `timers: slot_pool<TimerEntry>`, `tasks: Task[>..]`, `groups: SchedGroup[16]`), giving each `thread_fn` shard its own private copy while enabling 1-dot index types (`u32 in tasks`, `u8 in groups`) and `checkfree fn` zero-bounds-check hot paths.
- Coroutine frames hold **no `linear` locals across yields** (they stay tiny ~32–64 byte plain structs in `slot_pool<Handler>`).
- `Task` owns the `linear` handles to both `Conn` and the coroutine frame, and references its active timer via a 4-byte base-relative pool ref:
  ```goose
  type TaskId   = u32 in tasks;
  type GroupId  = u8 in groups;
  type ConnRef  = Conn&<u32 in conns.items>;
  type TimerRef = TimerEntry&<u32 in timers.items>;

  struct Conn {
      file_slot: u32,
      ring:      u64,
      rx_held:   linear RxBuf?,        // Parked PBUF_RING buffer while parsing
      tx_held:   linear TxBuf?,        // Parked TX slab slot while writing
      residual:  linear u8[:]?,        // From shard `rx_tail: slice_pool<u8>` (0 bytes when idle!)
  }

  struct Task {
      gen:       u32,
      live:      bool,
      group:     GroupId,
      timer:     TimerRef?,            // 4-byte base-relative link into timers.items (null = none)
      op_ud:     u64,                  // In-flight SQE user_data (for ASYNC_CANCEL)
      conn:      linear ConnRef?,
      frame:     linear Handler&<u32 in frames.items>?,
  }
  ```
- When a task finishes, times out, or is aborted, `conns.release(c) { ... }` **statically requires** recycling `rx_held`, `tx_held`, releasing `residual` back to `rx_tail`, and closing `file_slot`—compile-time zero-leak guarantee.
- Between two `yield`s, handlers freely use inner-block bump-allocated Goose locals (`var pkt: McPacket.. = ...;`) that tear down in a single stack-pointer store on block exit with zero allocator overhead.

### 4.3 Memory Pressure & `memory_reclaimer` (Seastar Trick)
Because Seagull manages fixed-size C buffer slabs (RX `PBUF_RING`, Small/Large TX slabs, `DmaBuffer` slabs) and Goose `slot_pool`/`slice_pool` arenas without an OS page cache or GC, sudden bursts (e.g., 500 players teleporting to new chunks) need structured backpressure instead of allocation failure:
- Each shard tracks slab watermarks (`low = 70%`, `high = 85%`, `critical = 95%`).
- Applications register reclaim priority levels (e.g., `ReclaimTarget`: 0 = drop clean pre-encoded chunk packet cache, 1 = flush/trim idle `rx_tail` `slice_pool` buffers, 2 = throttle new accepts / shed `SG_BULK` background work).
- When `poll_once` sees any slab or Goose pool budget cross `high`, it raises the shard's `reclaim_pressure` level so registered reclaim hooks (plain Goose functions invoked in priority order—no vtables!) free memory immediately before any `tx_alloc` returns exhausted.

---

## 5. Lock-Free N×N SMP Mesh, `alien` Bridge & Variable-Mode Enums

### Why Not Goose's Built-In `qput`/`qpoll` Alone?
Goose's built-in typed queues (`qput`/`qpoll<T>()`) allocate **one global queue per type `T`**. That works for a single shared work-pool, but Seastar-style shards need **directed** messaging (`send_to(dst_shard, msg)`) with zero cross-shard contention.

### Seagull's N×N Lock-Free SPSC Mesh (`src/sg_smp.c`) + Zero-Code `to_bytes`/`from_bytes`
- For `N` shards, Seagull allocates an `N × N` matrix of lock-free SPSC byte rings in shared `mmap` memory:
  - Each ring `(src -> dst)` has a **producer cache line** (`alignas(64) uint64_t tail; uint64_t cached_head;`) and a **consumer cache line** (`alignas(64) uint64_t head; uint64_t cached_tail;`) so cores never bounce cache lines!
  - **Zero manual serialization:** On shard `src`, outbound messages targeting shard `dst` are simply pushed into a local Goose variable-mode array `var batch: ShardMsg..[>..] = [];`. Once per reactor turn, `sg_smp_push(src, dst, to_bytes(batch)[..])` copies the entire packed batch into `ring[src][dst]` in one SPSC write (verified live: 4 mixed control + TCP + QUIC datagram messages serialize to 39 raw / 40 framed bytes!).
  - On shard `dst`, `sg_smp_pop_batch(...)` reads a framed batch into a stack-local `u8[>..]` scratch buffer and `from_bytes<ShardMsg..[>..]>(buf[..])` verifies and decodes it in one line—iterated with `for m in decoded { match m { SendBytes &s => ... } }` and freed in O(1) when the drain block exits!
- **Atomic `sleeping` flag wakeup coalescing (Seastar trick):**
  - Each shard has `alignas(64) _Atomic uint32_t sleeping` + `int eventfd`.
  - Before sleeping in `io_uring_enter`:
    1. `atomic_store_explicit(&self->sleeping, 1, memory_order_seq_cst);`
    2. Re-check all inbound SPSC rings for any message pushed just before step 1; if non-empty, set `sleeping = 0` and skip sleeping!
    3. Otherwise call `io_uring_enter` (which already polls `eventfd`).
  - When Shard `src` flushes its outbound batch to Shard `dst`:
    1. Advance `ring[src][dst].tail` with `memory_order_release`.
    2. Full barrier + check `if (atomic_load_explicit(&dst->sleeping, memory_order_acquire) == 1)`: only if sleeping, `atomic_exchange(&dst->sleeping, 0)` and write `1` to `dst->eventfd`.
  - **Result:** Under steady load, cross-shard messages incur **zero syscalls** and **zero locks**.

### Seastar `alien` Bridge (Non-Shard OS Threads → Shards)
Blocking third-party C libraries (Mojang HTTPS auth via `libcurl`, blocking DNS `getaddrinfo` pools, legacy admin DB clients) must **never** run directly on a Seagull shard thread.
- Each shard also owns one small **MPSC `alien` ingress ring** (`sg_alien_submit(dst_shard, bytes)`) protected by a tiny spin/mutex only on the foreign producer side and drained locklessly by the owning shard on every `poll_once`.
- Uses the exact same `atomic_exchange(&dst->sleeping, 0) == 1` → `eventfd` wakeup path, delivering flat `ShardMsg..` payloads cleanly into the shard without breaking core isolation.

### Variable-Mode Enums (`Enum..`) Throughout Seagull
Goose supports **fixed mode** (`E`) and **variable mode** (`E..`, exact size of the active variant + inline `u8[]` payloads + `&`-reference match bindings). Seagull maximizes variable-mode enums everywhere Goose permits them:

```goose
namespace seagull;

// Unified IPv4 / IPv6 address:
// - Fixed mode (`Addr`):    19 bytes (in structs, slot_pools, Wait)
// - Variable mode (`Addr..`): 7 bytes for V4, 19 bytes for V6
enum Addr {
    V4 { ip: u8[4],  port: u16 },
    V6 { ip: u8[16], port: u16 },
}

// Optional IP without port (PKTINFO local override):
// - Variable mode (`OptIp..`): 1 byte for None, 5 for V4, 17 for V6
enum OptIp {
    None,
    V4 { ip: u8[4] },
    V6 { ip: u8[16] },
}

// Cross-shard messages — serialized as packed variable-mode `ShardMsg..` across the
// N×N SMP SPSC mesh (and stored locally in `ShardMsg..[>..]` outbound batches):
enum ShardMsg {
    Shutdown,                                                          // 1 byte
    AdoptFd     { fd: i32 },                                           // 5 bytes
    CancelTask  { slot: u32, gen: u32 },                               // 9 bytes
    MetricsReq  { reply_shard: u16, req_id: u32 },                     // 7 bytes
    MetricsSnap { req_id: u32, shard: u16, conns: u32, rx_in_use: u32,
                  tx_in_use: u32, stalls: u32, cqes: u64, smp_rx: u64 },
    SendBytes   { conn_id: u32, data: u8[] },                          // 13 + len bytes
    SendDgram   { fd: i32, dst: Addr.., src: OptIp.., ecn: u8,
                  gso_size: u16, data: u8[] },
    AppPacket   { tag: u16, conn_id: u32, data: u8[] },                // app/world bridge
}

// Per-shard flight recorder / trace events (packed variable-mode ring `TraceEvent..[>..]`):
enum TraceEvent {
    Accept     { ts_ns: u64, slot: u32, peer: Addr.. },
    Close      { ts_ns: u64, slot: u32, reason: u8, errno: i32 },
    Stall      { ts_ns: u64, dur_us: u32, group: u8, slot: u32 },
    Timeout    { ts_ns: u64, slot: u32, kind: u8 },
    DiskSlow   { ts_ns: u64, dur_us: u32, bytes: u32, is_write: bool },
}
```

> **Where fixed mode is required by Goose:** Coroutine `Wait` (`yield`) and `Event` (`resume`) types, `slot_pool<T>` elements, and `extern fn` boundaries must be fixed-mode (Goose spec §7.10, §7.16). We keep `Wait` ≤ 24 bytes and `Event` ≤ 12 bytes by staging heavy UDP/Disk metadata onto the C descriptor before yielding.

---

## 6. CPU Scheduling: `SchedGroup`, `Latency` Budgets, `execution_stage`, Polling & Stall Detector

### 6.1 Fair-Share Scheduling Groups (`SchedGroup`) & `Latency` Budgets (Seastar + Glommio)
Each shard supports up to 16 lightweight scheduling groups (`groups: SchedGroup[16]`, indexed by `GroupId = u8 in groups`), combining Seastar's CFS `vruntime` shares with Glommio's per-queue latency contracts:

```goose
enum Latency {
    NotImportant,                 // Runs longer quanta when no latency-sensitive group is runnable
    Matters { budget_us: u32 },   // Tightens shard preemption budget + routes I/O to `latency_ring`
}

struct SchedGroup {
    active:   bool,
    shares:   u32,         // Relative CPU weight (default 1000; e.g. 100..4000)
    latency:  Latency,     // Fixed-mode (8 bytes)
    vruntime: u64,         // Weighted virtual runtime (scaled by 1024 / shares)
    run_ns:   u64,         // Total real CPU time consumed (metrics)
    ready:    u32[>..],    // Ring/queue of ready TaskIds
}
```

- When multiple groups have ready tasks, the reactor (`checkfree fn sched_pick`) picks the runnable group with the **lowest `vruntime`** (linear scan over ≤ 16 active groups takes ~10 ns).
- A newly woken empty group's `vruntime` is clamped to `max(group.vruntime, min_vruntime - task_quota_ns)` so an idle low-priority group cannot accumulate infinite credit.
- **Dynamic `task_quota`:** Effective quantum is `min(default_quota_us, min budget_us of runnable Latency.Matters groups)`—e.g. `250 µs` when `SG_NET_CTRL` is runnable, relaxing to `2,000 µs` when only `SG_BULK` background work is active.
- **Minecraft / QUIC example:**
  - `SG_NET_CTRL` (`shares = 1000`, `Latency.Matters { 250 }`): KeepAlive, player movement, QUIC ACKs/loss timers → I/O routed to `latency_ring`
  - `SG_GAME_IO` (`shares = 400`, `Latency.Matters { 1000 }`): gameplay packets, block updates, chat
  - `SG_BULK` (`shares = 100`, `Latency.NotImportant`): chunk encoding/compression, disk flushes, NBT compaction

### 6.2 Zero-Syscall Cooperative Preemption (`need_preempt`)
- `seagull::need_preempt()` performs two ultra-cheap checks with **zero syscalls**:
  1. **Did high-priority I/O land?** One atomic acquire load checking `latency_ring`'s CQ head ≠ tail (Glommio trick—preempts bulk work the microsecond a latency-sensitive packet or hot chunk load finishes!).
  2. **Did the current quantum expire?** Check against `quota_deadline_ns` (via cached/vDSO clock or an armed preemption flag).
- Long-running compute loops call `if seagull::need_preempt() { yield Wait.Yield; }` to cooperate cleanly.

### 6.3 `execution_stage` Batching (Seastar I-Cache + Goose `simd for` Synergy)
When 100+ packets or disk completions arrive in one CQE batch, running each item end-to-end through every protocol layer thrashes L1 instruction cache and blocks SIMD:
- Seagull provides a lightweight **`Stage<T>`** batching pattern (a shard-local `T[>..]` buffer flushed once per turn or when `len >= batch_limit`, e.g., 64 items).
- Example pipeline for a Minecraft server/proxy:
  1. Reap 64 RX completions → batch-decrypt (`AES-CFB8`) & batch-decompress (`libdeflate`)
  2. Batch-decode & apply to canonical world
  3. Batch-remap chunk block IDs using Goose's **`simd for`** (AVX2/AVX-512) → submit all TX SQEs in one `io_uring_enter`!

### 6.4 Adaptive Spin-Poll vs Interrupt Sleep
Each shard takes a `PollPolicy`:
- `PollPolicy.Sleep` (`spin_budget_us = 0`): Immediate `io_uring_enter` sleep when idle (ideal for dev laptops / battery / low traffic).
- `PollPolicy.Adaptive { spin_budget_us: 100 }`: Spin-polls `latency_ring` + `main_ring` CQs + SMP rings in pure userspace for up to `100 µs` after activity, eliminating syscall latency during bursts, then drops to 0% CPU sleep when idle.
- `PollPolicy.BusyPoll`: Continuous userspace polling (Seastar `--poll-mode` for dedicated ultra-low-latency cores).

### 6.5 Reactor Stall Detector
- Each shard updates an `alignas(64)` C struct on every turn:
  ```c
  struct sg_stall_state {
      _Atomic uint64_t turn_start_ns; // 0 when sleeping in io_uring_enter
      _Atomic uint32_t active_group;
      _Atomic uint32_t active_slot;
      _Atomic uint32_t stall_count;
  };
  ```
- A single low-priority C watchdog thread sleeps on a configurable interval (e.g. `10 ms`) and scans all shards' `turn_start_ns`.
- If `now_ns - turn_start_ns > stall_threshold_ms` (e.g. `25 ms`), it increments `stall_count`, emits a diagnostic warning (`[seagull] reactor stalled for 42 ms on shard 2 (group=1, slot=17)`), and optionally sends `SIGUSR2` to the stalled shard thread to capture a live stack trace via `backtrace()`.
- Zero overhead on the fast path (two relaxed/release stores per reactor turn).

---

## 7. Userspace Hierarchical Timer Wheel & Cached Clock

Rather than submitting tens of thousands of kernel `IORING_OP_TIMEOUT` SQEs for idle connection deadlines and QUIC PTO/pacing timers:

- **Cached monotonic clock:** `reactor.now_ns` is refreshed once per `poll_once` via vDSO `clock_gettime(CLOCK_MONOTONIC)` (zero syscalls inside coroutines).
- **4-level × 64-slot hierarchical timer wheel** (1 ms tick resolution) using **4-byte base-relative pool references** (`TimerEntry&<u32 in timers.items>?`) and **`checkfree fn`**:
  - Level 0: 64 × 1 ms = `64 ms` (QUIC pacing, ACK delays, short retries)
  - Level 1: 64 × 64 ms = `4.096 s` (QUIC PTO, connect timeouts, flush delays)
  - Level 2: 64 × 4.096 s = `~4.3 min` (Minecraft KeepAlive / idle socket timeouts)
  - Level 3: 64 × 4.3 min = `~4.6 hours` (long session TTLs)
  ```goose
  struct TimerEntry {
      deadline_ms: u64,
      task:        TaskId,
      gen:         u32,
      bucket:      u16,       // 0..255 across the 4×64 wheel buckets
      prev:        TimerRef?, // 4-byte base-relative link (no index math, no -1 sentinels)
      next:        TimerRef?,
  }
  var timers:  slot_pool<TimerEntry> = slot_pool<TimerEntry> { .. };
  var buckets: (TimerRef?)[256]      = [null; 256];
  ```
- **O(1) arm, O(1) cancel, O(1) expire, zero heap allocation, zero bounds checks** (`checkfree fn`), and ~1.41× faster relinking via Goose's base-relative addressing!
- **Single kernel wakeup:** When the shard is about to sleep in `io_uring_enter`, it asks `timers.next_deadline_ns()` and passes *one* relative timeout (`IORING_OP_TIMEOUT` or `io_uring_enter` `ext_arg` `struct __kernel_timespec`!) so the kernel wakes the shard at the exact earliest wheel expiry.
- **Socket op timeouts:** Arming a timeout on `Recv`/`Send`/`Connect`/`RecvMsg`/`SendMsg` simply inserts a wheel timer pointing to `(slot, gen)`—**zero extra SQEs on the fast path!** Only when the timer actually *fires* (the rare path) does the reactor submit `IORING_OP_ASYNC_CANCEL` for `tasks[slot].op_ud` and resume the coroutine with `Event.TimedOut`.

---

## 8. Coroutine ↔ Reactor Protocol (`Wait`, `Event`, Helpers)

```goose
// Fixed-mode Wait enum (<= 24 bytes across all variants).
// Heavy UDP addressing/cmsg and Disk offset/len metadata are staged on the
// C descriptor (tx_id / disk_id) before yielding so Wait stays tiny.
enum Wait {
    // TCP stream
    Recv      { file_slot: u32, timeout_ms: u32 },
    Send      { file_slot: u32, tx_id: u16, offset: u32, len: u32, flags: u8, timeout_ms: u32 }, // flags: bit0=ZC, bit1=MSG_MORE
    SendIov   { file_slot: u32, tx_id: u16, iov_count: u8, flags: u8, timeout_ms: u32 },         // scatter-gather header + body
    Splice    { file_slot: u32, sock_slot: u32, offset: u64, len: u32, timeout_ms: u32 },        // zero-copy file -> socket
    Connect   { addr: Addr, timeout_ms: u32 },
    // UDP / QUIC datagram (dst/src/ecn/gso staged via sg_tx_set_dgram)
    RecvMsg   { file_slot: u32, timeout_ms: u32 },
    SendMsg   { file_slot: u32, tx_id: u16, len: u32, flags: u8, timeout_ms: u32 },
    // Async Disk I/O (io_class: 0=HotRead, 1=Flush, 2=Compact)
    DiskRead  { file_slot: u32, disk_buf: u16, offset: u64, len: u32, io_class: u8 },
    DiskWrite { file_slot: u32, disk_buf: u16, offset: u64, len: u32, io_class: u8 },
    DiskSync  { file_slot: u32, datasync: bool, io_class: u8 },
    // Timers & cooperative concurrency
    Sleep     { ms: u32 },
    WaitSem   { sem_id: u32, units: u32, timeout_ms: u32 },
    WaitGate  { gate_id: u32 },
    WaitChan  { chan_id: u32, timeout_ms: u32 },
    Yield,
}

// Fixed-mode Event enum (<= 12 bytes).
enum Event {
    Started,
    Received  { rx_id: u16, len: u32 },  // TCP: len == 0 => EOF; UDP: recvmsg_out bytes
    Sent      { len: u32 },
    Connected { file_slot: u32 },
    DiskDone  { len: u32 },
    Acquired,                            // Semaphore / Gate / Channel ready
    TimedOut,
    Closed,                              // Peer reset / EPIPE / ECONNRESET / Gate closed
    Err       { code: i32 },             // Positive Linux errno
    Cancel,                              // Shard shutdown or explicit cancel
}
```

### `user_data` Encoding (64-bit, zero pointers)
```
 63                 32 31      24 23                       0
┌─────────────────────┬──────────┬──────────────────────────┐
│    gen (u32)        │ kind(u8) │     slot_idx (u24)       │
└─────────────────────┴──────────┴──────────────────────────┘
```
- `kind`: `OP_ACCEPT`, `OP_CONNECT`, `OP_RECV`, `OP_SEND`, `OP_RECVMSG`, `OP_SENDMSG`, `OP_DISK_READ`, `OP_DISK_WRITE`, `OP_DISK_SYNC`, `OP_CANCEL`, `OP_CLOSE`, `OP_WAKE`, `OP_SIGNAL`.
- Any CQE whose `gen` does not match `tasks[slot_idx].gen` is discarded (recycling any `PBUF_RING` `rx_id` or `CQE_F_NOTIF` `tx_id` first).

### Case-Function Dispatch & Composable Helper Coroutines
- The reactor dispatches each yielded `Wait` via Goose **case functions** (`fn on_wait(w: Wait.Recv, t: TaskId)`, `fn on_wait(w: Wait.SendMsg, t: TaskId)`, …) called as `on_wait(w, task_id)`—zero giant nested `match` blocks, and each variant handler is individually `checkfree fn`-verified.
- Application handlers call high-level `coro fn` helpers (using `yield ... as (...)` variant narrowing) that splice into the caller's state machine:
  - **TCP:** `recv_chunk`, `send_all`, `send_iov` (scatter-gather with `MSG_MORE` / `ZC`), `send_file_splice` (zero-copy `IORING_OP_SPLICE`), `tcp_connect`
  - **UDP / QUIC:** `recv_dgram` (returns `rx_id` + parsed `DgramMeta`), `send_dgram` (with `Addr`, `OptIp`, `ecn`, `gso_size`, optional `zc`)
  - **Disk:** `disk_read`, `disk_write`, `disk_fsync`, `disk_fdatasync`
  - **Timers & Sync:** `sleep_ms`, `sem_acquire`, `gate_close_wait`, `chan_recv`, `yield_now`

---

## 9. Cooperative Concurrency Primitives (`Gate`, `Semaphore`, `Channel`)

All three live per-shard in pure Goose (`slot_pool`-backed with 4-byte base-relative waiter links `Waiter&<u32 in waiters.items>?`, `u32 in ...` index types, `checkfree fn` hot paths, zero locks, zero heap):

1. **`Gate` (Seastar graceful teardown):**
   - `gate_enter(g) -> bool`: increments `active_count` if open; returns `false` once closing.
   - `gate_leave(g)`: decrements `active_count`; if closing and `active_count == 0`, wakes the task waiting on `Wait.WaitGate`.
   - `coro fn gate_close(g)`: marks gate closed and suspends (`Wait.WaitGate`) until every in-flight task has left. Essential for safe shard shutdown and subsystem teardown without UAF.

2. **`Semaphore` (Cooperative backpressure & memory budgeting):**
   - `sem_try_acquire(s, units) -> bool` / `coro fn sem_acquire(s, units, timeout_ms) -> bool` / `sem_release(s, units)`.
   - FIFO waiter ring of `(slot_idx, gen, units)` inside the semaphore; wakes waiters when enough units return (or aborts waiter on timeout/cancel).
   - **Key server use:** Cap per-connection or per-shard queued outbound bytes (`units = byte_len`) so a slow client cannot exhaust the shard's TX slab.

3. **`Channel<T>` (Intra-shard coroutine-to-coroutine pipe):**
   - Fixed-capacity ring buffer of flat values `T` + producer/consumer waiter slots (`Wait.WaitChan`). Lets a shard separate e.g. a UDP reader coroutine from per-session writer/timer coroutines cleanly without cross-thread overhead.

---

## 10. TCP, QUIC-Grade UDP, NAPI Polling & Scatter-Gather Networking

### Dual-Stack TCP
- `sg_tcp_listen(addr, backlog, reuseport)` with `SO_REUSEADDR`, `SO_REUSEPORT`, `TCP_NODELAY`, `IPV6_V6ONLY=0` (when IPv6 wildcard), and optional `TCP_FASTOPEN`.
- Direct accept into the shard's fixed file table (`IORING_OP_ACCEPT` with `file_index`, upgrading to `IORING_ACCEPT_MULTISHOT`).
- `IORING_OP_RECV` (`IOSQE_BUFFER_SELECT` → `PBUF_RING`), `IORING_OP_SEND` / `IORING_OP_SENDMSG` (scatter-gather `iovec[..8]` so a VarInt/protocol header can be prepended without copying the payload!).
- **Integrated Kernel NAPI Polling (`IORING_REGISTER_NAPI`, Linux 6.9+ / 6.12):** Opt-in per shard (`busy_poll_to_us`), polling NIC RX queues directly inside `io_uring_enter` for sub-10 µs network tail latency without `SQPOLL` core waste.

### QUIC-Grade UDP
- `sg_udp_bind(addr, reuseport, quic_opts)`:
  - `SO_REUSEADDR`, `SO_REUSEPORT`
  - `IP_PKTINFO` / `IPV6_RECVPKTINFO` (exact local destination IP for multi-homed reply routing)
  - `IP_RECVTOS` / `IPV6_RECVTCLASS` (RFC 9000 ECN bits)
  - `IP_MTU_DISCOVER = IP_PMTUDISC_PROBE` / `IPV6_MTU_DISCOVER` (Don't Fragment for DPLPMTUD)
  - `UDP_GRO = 1` (kernel coalesces incoming packets from the same 4-tuple into one `PBUF_RING` buffer)
- **Recv:** `IORING_OP_RECVMSG` + `IOSQE_BUFFER_SELECT` writes `struct io_uring_recvmsg_out` + peer `sockaddr` + `cmsg` (PKTINFO, ECN, `UDP_GRO` stride) + payload directly into one `PBUF_RING` buffer; `sg_rx_parse_dgram` extracts `DgramMeta`.
- **Send + GSO:** `sg_tx_set_dgram(ring, tx_id, dst, src, ecn, gso_size)` stages `sockaddr` + `cmsg` (`UDP_SEGMENT`, `IP_TOS`/`IPV6_TCLASS`, `PKTINFO`) into `tx_id`'s C descriptor; one `IORING_OP_SENDMSG` (or `SENDMSG_ZC`) transmits an entire QUIC pacing burst!
- **QUIC Connection Migration Sharding (`SO_ATTACH_REUSEPORT_CBPF`):**
  - `sg_udp_attach_cid_filter(fd, shard_count, cid_offset, shard_mask)` installs a tiny classic BPF program on the `SO_REUSEPORT` UDP socket group. For QUIC short-header packets (`(first_byte & 0x80) == 0`), the kernel reads the server-chosen Connection ID's embedded shard byte and steers the packet straight to the owning shard even when the client migrates from Wi-Fi to LTE!

---

## 11. Async `DmaFile` (`O_DIRECT`), Pipelined Streams & `fair_queue` Disk Scheduler

Designed directly for custom on-disk world/chunk/region storage alongside networking (combining Glommio's `DmaFile`/`DmaBuffer`/`StreamReader` and Seastar's `read_ahead`/`file_data_sink`/`fair_queue`):

### 11.1 `DmaFile` & Aligned `DmaBuffer`
- `sg_file_open` opens files with `O_DIRECT | O_CLOEXEC` (or buffered fallback for tmpfs/unsupported filesystems), queries logical block size (`4096 B`), and installs the fd into the shard's `FIXED_FILES` table.
- All `O_DIRECT` transfers use 4 KiB page-aligned slots from the shard's registered `DmaBuffer` slab (guarded by Goose `linear DmaBuf?` handles).
- Supported ops: `IORING_OP_READ`, `IORING_OP_WRITE`, `IORING_OP_FSYNC` (`IORING_FSYNC_DATASYNC`), `IORING_OP_FALLOCATE`, `IORING_OP_STATX`, `IORING_OP_CLOSE`.
- Zero-copy Goose persistence: self-relative arenas (such as Minecraft chunk/NBT `NbtNode..[>..]`) serialize directly into a `DmaBuffer` via `bytes_of` and load back verified via `from_bytes`.

### 11.2 Pipelined `DmaStreamReader` (`read_ahead`) & `DmaStreamWriter`
- **`DmaStreamReader`:** Sequential reader over `DmaFile` with configurable `read_ahead` depth (e.g., 2–4 buffers). Automatically keeps `read_ahead` aligned `IORING_OP_READ`s in flight ahead of the current cursor, hiding NVMe round-trip latency when scanning region files or WAL logs.
- **`DmaStreamWriter`:** Coalesces arbitrary unaligned writes into 4 KiB-aligned `DmaBuffer` blocks, automatically flushing full blocks asynchronously in the background (bounded by a `Semaphore` so dirty write buffers stay capped), padding/truncating the final block on close + `fdatasync`.

### 11.3 Dual-Cost `fair_queue` Userspace Disk I/O Scheduler (Seastar + Glommio)
Real NVMe devices saturate on **both** IOPS (small random 4 KiB reads) and bandwidth (large sequential 64 KiB writes), and writes carry ~2–4× higher flash cost than reads:
- Three configurable disk I/O classes per shard:
  - `IO_CLASS_HOT_READ` (`shares = 1000`, routes to `latency_ring` or `poll_ring`): chunk loads for moving players
  - `IO_CLASS_FLUSH` (`shares = 300`, `main_ring`): dirty chunk autosaves / WAL appends
  - `IO_CLASS_COMPACT` (`shares = 100`, `main_ring`): region compaction / background GC
- Each queued disk op is charged a dual token cost:
  `cost = base_iops_cost + (bytes / 4096) * (is_write ? write_bw_weight : read_bw_weight)`
- Dispatched via Seastar's virtual-time `fair_queue` bounded by per-shard `max_in_flight_ops` and `max_in_flight_cost`, preventing background saves or compaction from starving hot chunk loads or network tail latency.

---

## 12. Workspace Package Boundaries & L7 Layering Contract

This repository is a multi-package Goose workspace separating **core scheduling/rings** from **each L4 transport and storage package**, while keeping **all L7 protocols** in separate external repositories:

```
                     ┌───────────────────┐
                     │ packages/seagull  │   Core reactor, io_uring rings, SMP, timers,
                     │  (core runtime)   │   SchedGroup, Gate/Sem/Chan, buffer slabs
                     └─────────┬─────────┘
          ┌────────────────────┼────────────────────┐
          ▼                    ▼                    ▼
┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐
│  seagull_tcp     │ │  seagull_udp     │ │  seagull_disk    │
│ (L4 TCP streams, │ │ (L4 UDP datagrams│ │ (O_DIRECT DmaFile│
│  splice, framing)│ │  GSO/GRO/ECN/BPF)│ │  fair_queue, RA) │
└──────────────────┘ └────────┬─────────┘ └──────────────────┘
                              ▼
                     ┌──────────────────┐
                     │  seagull_quic    │
                     │ (L4 QUIC over    │
                     │  seagull_udp)    │
                     └──────────────────┘

External L7 repos: HTTP (on tcp + quic), DNS (on udp + tcp), Minecraft (on tcp + udp + disk)
```

### What External L7 Repos Get From These Packages
- **HTTP/1.1–3, HTML, JSON, Images/Media** (built on `seagull_tcp` + `seagull_quic` + `seagull_disk`):
  - `seagull_tcp` `recv_until` (`\r\n\r\n`, `\r\n`) & `recv_exact` over `PBUF_RING` + `slice_pool<u8>` for zero-alloc header parsing.
  - `Wait.SendIov` + `MSG_MORE` for 1-packet header + bump-stack HTML/JSON body sends (1-instruction teardown).
  - `Wait.Splice` (`IORING_OP_SPLICE`) for plaintext zero-copy static/image streaming, and `seagull_disk` `DmaStreamReader` + `SEND_ZC` / `seagull_quic` for TLS/H2/H3 streaming bounded by `Semaphore` backpressure and `memory_reclaimer` hot asset caches.
- **DNS** (built on `seagull_udp` + `seagull_tcp`): non-blocking UDP/TCP DNS queries on `io_uring` sockets with 1 ms timer-wheel retries.
- **Minecraft & binary game servers** (built on `seagull_tcp` + `seagull_udp` + `seagull_disk`):
  - `seagull_tcp` `recv_varint` + `recv_exact` framing, `SendIov` header prepending, `Stage<T>` + `simd for` chunk block-state remapping, `seagull_disk` zero-copy `bytes_of`/`from_bytes` persistence, and `seagull` SMP `ShardMsg..` + `alien` auth workers.

---

## 13. Graceful Shutdown (`signalfd`), Observability & Flight Recorder

### Graceful Shutdown
1. At startup (before spawning shard threads), block `SIGINT` and `SIGTERM` process-wide (`pthread_sigmask`).
2. Shard 0 creates a `signalfd` for `SIGINT | SIGTERM` and arms an `IORING_OP_POLL_ADD` on it.
3. On signal arrival, Shard 0 broadcasts `ShardMsg.Shutdown` across the N×N SMP mesh to every shard (waking sleeping shards via `eventfd`).
4. Each shard stops accepting new connections, cancels/notifies idle tasks with `Event.Cancel`, closes its `Gate`s (draining active handlers and disk flushes up to a configurable shutdown deadline), destroys its `io_uring`, and joins cleanly.

### Zero-Lock Observability & Flight Recorder
- Every shard maintains a flat `ShardMetrics` struct (updated with plain increments—zero atomics!):
  - Connections accepted / active / closed / timed out
  - SQEs submitted, CQEs reaped, `io_uring_enter` calls vs spin-poll hits
  - RX `PBUF_RING` buffers in flight / high-water mark / replenishes
  - TX small/large slab in flight / backpressure waits / `SEND_ZC` notifications
  - SMP messages sent / received / `eventfd` wakes issued vs coalesced (avoided)
  - Timer wheel active count / expirations
  - Disk ops / bytes / queue depth per I/O class
  - Per-`SchedGroup` CPU nanoseconds + Reactor Stall count
- Metrics are queried on demand via `ShardMsg.MetricsReq` → `ShardMsg.MetricsSnap` over the SMP mesh (no cross-thread locks!).
- Optional **Flight Recorder**: a bounded per-shard `TraceEvent..[>..]` variable-mode ring buffer dumped on stall or fatal error.

---

## 14. C Shim Specification (`src/sg_*.c`)

### Build Sidecar (`seagull.build`)
```goose
c_sources_linux = [
    "src/sg_uring.c",
    "src/sg_net.c",
    "src/sg_smp.c",
    "src/sg_sys.c",
];
c_include = ["include"];
c_flags_cc = ["-O2", "-Wall", "-Wextra", "-D_GNU_SOURCE"];
c_libs_linux = ["pthread"];
```

Zero third-party dependencies (`libc`, `pthread`, and Linux kernel `<linux/io_uring.h>`, `<linux/filter.h>`, `<netinet/udp.h>` headers only).

### Modular C Breakdown
- **`src/sg_uring.c` (~600 LOC):** Raw `io_uring_setup` (`SINGLE_ISSUER | DEFER_TASKRUN`, plus multi-ring `latency_ring` polling on `main_ring`, opt-in `IORING_SETUP_IOPOLL` `poll_ring`, and opt-in `IORING_REGISTER_NAPI`), `mmap` SQ/CQ/SQEs, `IORING_REGISTER_PBUF_RING`, `IORING_REGISTER_BUFFERS` (two-tier TX + aligned `DmaBuffer` slabs), `IORING_REGISTER_FILES`, SQE submission helpers (`ACCEPT`, `CONNECT`, `RECV`, `SEND` with `MSG_MORE`/`SEND_ZC`, `SENDMSG` scatter-gather `iovec[..8]` + QUIC `UDP_SEGMENT`/`ECN`/`PKTINFO`, `RECVMSG`, `SPLICE` with reusable pipe pool, `READ`, `WRITE`, `FSYNC`, `FALLOCATE`, `CANCEL`, `CLOSE`, `POLL_ADD`), lockless `sg_ring_has_cqes` (1-load `latency_ring` preemption check), `sg_reap_cqes`, `sg_submit_and_wait` (`ext_arg` timeout), and `sg_rx_parse_dgram`.
- **`src/sg_net.c` (~250 LOC):** Dual-stack IPv4/IPv6 TCP listen/connect, QUIC-configured UDP bind (`PKTINFO`, `RECVTOS`/`RECVTCLASS`, `PMTUDISC_PROBE`, `UDP_GRO`, `SO_REUSEPORT`), scatter-gather `iovec` & `msghdr`/`cmsg` (`UDP_SEGMENT`, `ECN`, `PKTINFO`) builders, and `SO_ATTACH_REUSEPORT_CBPF` QUIC CID filter.
- **`src/sg_smp.c` (~250 LOC):** N×N cache-line-padded lock-free SPSC byte ring mesh, per-shard MPSC `alien` ingress ring (for external blocking threads), per-shard `eventfd` + atomic `sleeping` flag wakeup coalescing, and non-blocking batch read/write helpers.
- **`src/sg_sys.c` (~220 LOC):** `/sys/devices/system/cpu` topology & NUMA discovery (`Placement`: `Unbound`/`Fixed`/`MaxSpread`/`MaxPack`), `sched_setaffinity` CPU pinning, vDSO `clock_gettime(CLOCK_MONOTONIC)`, `signalfd` setup, `O_DIRECT` file open + block-size query, and the Stall Detector watchdog thread (`backtrace()`).

### Core `extern fn` Contract (SoA Flat Parameters — Zero Struct-Packing Risk)
All CQE harvesting and address/metadata crossings pass flat scalars or Goose slices (`u64[:]`, `i32[:]`, `u32[:]`, `u16[:]`, `u8[:]`) so `goose run` (TinyCC) and `goose build` (Clang/GCC) share an identical, alignment-safe ABI.

---

## 15. Repository Layout & Phased Implementation Roadmap

```
seagull/                          # Multi-package Goose workspace
  README.md
  DESIGN.md
  .mise.toml                      # Pins github:aardappel/goose = "latest"
  Makefile                        # Workspace check/test/build targets
  packages/
    seagull/                      # Core runtime (`namespace seagull;`)
      README.md
      seagull.goose               # Public core API: Reactor, Wait, Event, Addr, OptIp
      seagull.build               # C sidecar compiling src/sg_*.c on Linux
      uring.goose                 # Low-level extern fn bindings
      timer.goose                 # 4-level × 64-slot hierarchical timer wheel
      sched.goose                 # CFS SchedGroup + Latency budgets + task_quota + Stage<T>
      sync.goose                  # Cooperative Gate, Semaphore, Channel
      smp.goose                   # ShardMsg.. serialization + N×N SMP mesh + alien bridge
      shard.goose                 # Thread-per-core launcher, Placement, signalfd drain
      metrics.goose               # Zero-lock ShardMetrics + TraceEvent.. flight recorder
      include/
        sg_uring.h
        sg_net.h
        sg_smp.h
        sg_sys.h
      src/
        sg_uring.c
        sg_net.c
        sg_smp.c
        sg_sys.c
      test/
        c_uring_test.c            # Standalone C tests: io_uring TCP/UDP/GSO/splice/disk/fixed-files
        c_smp_test.c              # Standalone C tests: N×N SPSC mesh + alien + wakeup coalescing
        test_reactor.goose        # Core single-shard reactor, timers, Gate, Semaphore
        test_shards.goose         # Multi-shard SMP ShardMsg.., signalfd shutdown, stalls
    seagull_tcp/                  # L4 TCP package (`namespace seagull_tcp;`)
      README.md
      seagull_tcp.goose           # Listeners, TcpConn, SendIov, MSG_MORE, Splice, TcpConnect
      stream.goose                # Sans-I/O StreamBuf (recv_until, recv_exact, recv_varint)
      test/
        test_tcp.goose
    seagull_udp/                  # L4 UDP package (`namespace seagull_udp;`)
      README.md
      seagull_udp.goose           # UdpSocket, DgramMeta, GSO/GRO, ECN, PKTINFO, CID BPF filter
      test/
        test_udp.goose
    seagull_quic/                 # L4 QUIC package (`namespace seagull_quic;`)
      README.md
      seagull_quic.goose          # RFC 9000 transport over seagull + seagull_udp
      test/
        test_quic.goose
    seagull_disk/                 # Async O_DIRECT disk package (`namespace seagull_disk;`)
      README.md
      seagull_disk.goose          # DmaFile, DmaStreamReader/Writer, dual-cost fair_queue
      test/
        test_disk.goose
  examples/
    workspace_smoke.goose         # Multi-package import smoke test
    tcp_echo.goose                # Multi-shard TCP echo server + benchmark
    udp_quic_echo.goose           # Multi-shard UDP echo with GRO/GSO/ECN + CID steering
    static_splice.goose           # Minimal SendIov + MSG_MORE + IORING_OP_SPLICE demo
    disk_bench.goose              # O_DIRECT async storage benchmark
```

### Phased Roadmap

- **Phase 1 — C Core (`packages/seagull/src/sg_*.c`) + C Test Suite**
  - Raw `io_uring` (`SINGLE_ISSUER | DEFER_TASKRUN`, `main_ring` + `latency_ring` fd-poll + opt-in `IOPOLL` `poll_ring`), `PBUF_RING`, two-tier TX + aligned `DmaBuffer` slabs, `FIXED_FILES`, TCP + QUIC UDP (`RECVMSG`/`SENDMSG`, ECN, `PKTINFO`, `UDP_GSO`/`GRO`), `SPLICE`, `O_DIRECT` file ops, `ext_arg` wait timeout.
  - Lock-free N×N SPSC SMP mesh + `alien` MPSC ingress ring + atomic `sleeping`-flag `eventfd` coalescing + topology-aware `Placement` (`MaxSpread`/`MaxPack`/`Fixed`) + `signalfd` + Stall Detector.
  - Verified by `packages/seagull/test/c_uring_test.c` and `c_smp_test.c`.

- **Phase 2 — Core Goose Reactor (`packages/seagull`) + `seagull_tcp` & `seagull_udp` Single-Shard**
  - Core `uring.goose`, `timer.goose` (hierarchical 4×64 wheel with 4-byte base-relative pool refs, `checkfree fn`), `sched.goose` (`SchedGroup` + `Latency.Matters` dynamic `task_quota` + 1-load `latency_ring` `need_preempt` + `Stage<T>`), `sync.goose` (`Gate`, `Semaphore`, `Channel`), `seagull.goose`.
  - Linear `Conn`/`FileHandle`/`RxBuf`/`TxBuf`/`rx_tail` (`slice_pool<u8>`) ownership, `memory_reclaimer` hooks, and case-function `on_wait` dispatch.
  - L4 `packages/seagull_tcp` (`recv_chunk`, `send_all`, `send_iov`, `send_file_splice`, `tcp_connect`, `stream.goose`) and `packages/seagull_udp` (`recv_dgram`, `send_dgram`, `DgramMeta`).
  - Verified by `test_reactor.goose`, `test_tcp.goose`, `test_udp.goose` under both `goose run` and `goose build`.

- **Phase 3 — Multi-Shard SMP (`ShardMsg..`), `alien`, `SO_REUSEPORT` + CID Steering, Shutdown & Stall Detector**
  - `smp.goose` (zero-code `to_bytes`/`from_bytes` `ShardMsg..[>..]` over N×N SPSC rings + `alien` bridge), `shard.goose` (symmetric & asymmetric `NetIo`/`Compute` roles, `Placement`), `metrics.goose` (`ShardMetrics` + `TraceEvent..`).
  - `SO_ATTACH_REUSEPORT_CBPF` CID shard steering in `seagull_udp` + `signalfd` `Gate`-drained shutdown.
  - Verified by `test_shards.goose`, `examples/tcp_echo.goose`, and `examples/udp_quic_echo.goose`.

- **Phase 4 — `seagull_disk`, `seagull_quic` Foundation & Advanced `io_uring` Tuning**
  - `packages/seagull_disk`: `DmaFile`, pipelined `read_ahead` `DmaStreamReader`, coalescing `DmaStreamWriter`, dual-cost IOPS+bandwidth `fair_queue` scheduler, `examples/disk_bench.goose`.
  - `packages/seagull_quic`: QUIC L4 transport layered on `seagull_udp` + timer wheel + GSO/GRO + CID steering.
  - Enable `IORING_ACCEPT_MULTISHOT`, `IORING_RECV_MULTISHOT` (TCP & UDP), `IORING_OP_SEND_ZC`/`SENDMSG_ZC`, `IORING_REGISTER_NAPI`, and optional `epoll` fallback backend.

*(All L7 protocols—HTTP/HTML/JSON, DNS, Minecraft—live in separate repositories importing `seagull`, `seagull_tcp`, `seagull_udp`, `seagull_quic`, and/or `seagull_disk`.)*

---

## 16. Open Design Decisions

1. **Multishot in Phase 1 vs Phase 4:** Keep Phase 1 single-shot `ACCEPT` + `RECV`/`RECVMSG` (`PBUF_RING`) for clean bring-up, then flip on `IORING_ACCEPT_MULTISHOT` and `IORING_RECV_MULTISHOT` once the Goose reactor passes all tests?
2. **Stall detector stack traces:** Start with watchdog log + shard/group/slot reporting in Phase 1, and make `SIGUSR2` `backtrace()` opt-in via config flag (since signal handlers inside `io_uring` need care)?
3. **`.mise.toml` in `seagull/`:** Add `.mise.toml` pinning `github:aardappel/goose = "latest"` so `goose` works directly inside `/home/a/repo/github.com/elee1766/seagull`?
