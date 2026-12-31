#ifndef SEAGULL_NET_H
#define SEAGULL_NET_H

#include "sg_types.h"

/* ---- TCP sockets (dual-stack IPv4 / IPv6) ---- */
int32_t sg_tcp_listen(uint8_t family, sg_csl_u8 ip, uint16_t port,
                      int32_t backlog, bool reuseport, bool fastopen);
int32_t sg_tcp_socket(uint8_t family);
int32_t sg_tcp_configure_accepted(int32_t fd);

/* ---- UDP / QUIC sockets (dual-stack IPv4 / IPv6) ---- */
/*
 * Bind non-blocking UDP socket. When `quic_opts` is true, configures:
 *   IP_PKTINFO / IPV6_RECVPKTINFO, IP_RECVTOS / IPV6_RECVTCLASS (ECN),
 *   IP_PMTUDISC_PROBE / IPV6_MTU_DISCOVER (DF), and UDP_GRO (best-effort).
 */
int32_t sg_udp_bind(uint8_t family, sg_csl_u8 ip, uint16_t port,
                    bool reuseport, bool quic_opts);

/*
 * Attach SO_ATTACH_REUSEPORT_CBPF filter to steer QUIC short-header packets
 * (first byte bit 7 == 0) using `payload[cid_byte_offset] % shard_count`
 * so migrated QUIC connections stay pinned to their owning shard.
 * Long-header packets (Initial/Handshake) fall back to 4-tuple hash or shard 0.
 * Returns 0 on success or -errno.
 */
int32_t sg_udp_attach_cid_filter(int32_t fd, uint32_t shard_count, uint32_t cid_byte_offset);

/* Query actual bound local port (useful when binding port 0 in tests). */
int32_t sg_sock_local_port(int32_t fd);
/* Query peer IP/port of connected TCP socket. out_ip must be >= 16 bytes. Returns family (4/6) or -errno; writes port to out_port[0]. */
int32_t sg_sock_peer_addr(int32_t fd, sg_sl_u8 out_ip, sg_sl_u16 out_port);

/* Synchronous close helper (for setup error paths). */
void    sg_close_sync(int32_t fd);

#endif /* SEAGULL_NET_H */
