# seagull_disk

Async `O_DIRECT` disk I/O package built on `seagull` (`import seagull from "../seagull";`).

Provides 4 KiB-aligned `DmaFile` / `DmaBuffer` ops, pipelined `read_ahead` `DmaStreamReader`, coalescing `DmaStreamWriter`, zero-copy Goose `bytes_of` / `from_bytes` persistence, and a Seastar/Glommio dual-cost (IOPS + bandwidth) `fair_queue` disk I/O scheduler.
