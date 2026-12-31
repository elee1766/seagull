# seagull_tcp

L4 TCP transport package built on `seagull` (`import seagull from "../seagull";`).

Provides dual-stack IPv4/IPv6 listeners (`SO_REUSEPORT`, `TCP_NODELAY`, `TCP_FASTOPEN`), direct fixed-file accept, `PBUF_RING` receives, `SendIov` scatter-gather + `MSG_MORE` + `SEND_ZC`, `IORING_OP_SPLICE` zero-copy file→socket streaming, outbound `TcpConnect`, and sans-I/O `StreamBuf` framing (`recv_until`, `recv_exact`, `recv_varint`) over `slice_pool<u8>`.
