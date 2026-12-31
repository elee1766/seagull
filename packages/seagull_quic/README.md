# seagull_quic

L4 QUIC transport package (RFC 9000) built on `seagull` + `seagull_udp`.

Layers QUIC connection/stream multiplexing, loss detection & congestion control, PTO/pacing timers (on `seagull`'s 1 ms timer wheel), `UDP_GSO`/`UDP_GRO` packet batching, ECN validation, and `SO_ATTACH_REUSEPORT_CBPF` Connection-ID shard steering across client migrations.
