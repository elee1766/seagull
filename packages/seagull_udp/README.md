# seagull_udp

L4 UDP datagram transport package built on `seagull` (`import seagull from "../seagull";`).

Provides dual-stack IPv4/IPv6 `RECVMSG` (`PBUF_RING` + `io_uring_recvmsg_out`) with `DgramMeta` (`peer`, `PKTINFO` local IP, ECN, `UDP_GRO`), `SENDMSG` / `SENDMSG_ZC` with `UDP_SEGMENT` GSO bursts, `IP_PMTUDISC_PROBE` (DF/PMTUD), `SO_REUSEPORT`, and `SO_ATTACH_REUSEPORT_CBPF` shard steering.
