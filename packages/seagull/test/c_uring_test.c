#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_net.h"
#include "sg_sys.h"
#include "sg_types.h"
#include "sg_uring.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

#define CHECK_EQ_I64(a, b)                                                       \
    do {                                                                         \
        int64_t _va = (int64_t)(a);                                              \
        int64_t _vb = (int64_t)(b);                                              \
        if (_va != _vb) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n",              \
                    __FILE__, __LINE__, #a, (long long)_va, #b, (long long)_vb); \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static const uint8_t LO_IP4[4] = {127, 0, 0, 1};

static inline sg_csl_u8 csl(const void *p, int64_t n) {
    sg_csl_u8 s = {(const uint8_t *)p, n};
    return s;
}

static inline sg_sl_u8 sl_u8(void *p, int64_t n) {
    sg_sl_u8 s = {(uint8_t *)p, n};
    return s;
}

typedef struct {
    uint64_t ud[32];
    int32_t  res[32];
    uint32_t flags[32];
    uint16_t bid[32];
} cqe_batch_t;

static int32_t wait_cqes(uint64_t ring, uint32_t target_ring,
                         uint32_t min_complete, uint64_t timeout_ns,
                         cqe_batch_t *b) {
    sg_sl_u64 sud = {b->ud, 32};
    sg_sl_i32 sres = {b->res, 32};
    sg_sl_u32 sflags = {b->flags, 32};
    sg_sl_u16 sbid = {b->bid, 32};
    return sg_ring_submit_and_wait(ring, target_ring, min_complete, timeout_ns,
                                   sud, sres, sflags, sbid);
}

static void cancel_and_drain(uint64_t ring, uint64_t target_ud, uint64_t cancel_ud) {
    CHECK_EQ_I64(sg_submit_cancel(ring, SG_RING_MAIN, target_ud, cancel_ud), 0);

    bool got_cancel = false;
    int32_t cancel_res = 0;
    bool target_done = false;
    cqe_batch_t b;

    while (!got_cancel || (cancel_res == 0 && !target_done)) {
        int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
        CHECK(n > 0);
        for (int32_t i = 0; i < n; i++) {
            if ((b.flags[i] & SG_CQE_F_BUFFER) != 0u) {
                sg_rx_recycle(ring, b.bid[i]);
            }
            if (b.ud[i] == cancel_ud) {
                got_cancel = true;
                cancel_res = b.res[i];
            } else if (b.ud[i] == target_ud && (b.flags[i] & SG_CQE_F_MORE) == 0u) {
                target_done = true;
            }
        }
    }
}

/* Helper: connect a loopback TCP pair on main_ring, returning (srv_fd, cli_fd). */
static void connect_tcp_pair(uint64_t ring, int32_t *out_srv_fd, int32_t *out_cli_fd) {
    int32_t lfd = sg_tcp_listen(SG_AF_V4, csl(LO_IP4, 4), 0u, 16, false, false);
    CHECK(lfd >= 0);
    int32_t port = sg_sock_local_port(lfd);
    CHECK(port > 0);

    int32_t cfd = sg_tcp_socket(SG_AF_V4);
    CHECK(cfd >= 0);

    CHECK_EQ_I64(sg_submit_accept(ring, SG_RING_MAIN, lfd, false, false, 1001u), 0);
    CHECK_EQ_I64(sg_submit_connect(ring, SG_RING_MAIN, cfd, false,
                                   SG_AF_V4, csl(LO_IP4, 4), (uint16_t)port, 1002u), 0);

    int32_t sfd = -1;
    bool connected = false;
    cqe_batch_t b;
    while (sfd < 0 || !connected) {
        int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
        CHECK(n > 0);
        for (int32_t i = 0; i < n; i++) {
            if (b.ud[i] == 1001u) {
                CHECK(b.res[i] >= 0);
                sfd = b.res[i];
            } else if (b.ud[i] == 1002u) {
                CHECK_EQ_I64(b.res[i], 0);
                connected = true;
            }
        }
    }

    CHECK_EQ_I64(sg_tcp_configure_accepted(sfd), 0);
    sg_close_sync(lfd);
    *out_srv_fd = sfd;
    *out_cli_fd = cfd;
}

/* ---- Test 1: TCP loopback + fixed files + PBUF_RING + send_iov (MSG_MORE) ---- */
static void test_tcp_loopback(uint64_t ring) {
    int32_t lfd = sg_tcp_listen(SG_AF_V4, csl(LO_IP4, 4), 0u, 16, false, false);
    CHECK(lfd >= 0);
    int32_t port = sg_sock_local_port(lfd);
    CHECK(port > 0);

    int32_t lslot = sg_file_register(ring, lfd);
    CHECK(lslot >= 0);
    CHECK_EQ_I64(sg_file_raw_fd(ring, (uint32_t)lslot), lfd);

    int32_t cfd = sg_tcp_socket(SG_AF_V4);
    CHECK(cfd >= 0);
    int32_t cslot = sg_file_register(ring, cfd);
    CHECK(cslot >= 0);

    CHECK_EQ_I64(sg_submit_accept(ring, SG_RING_MAIN, lslot, true, false, 10u), 0);
    CHECK_EQ_I64(sg_submit_connect(ring, SG_RING_MAIN, cslot, true,
                                   SG_AF_V4, csl(LO_IP4, 4), (uint16_t)port, 11u), 0);

    int32_t sfd = -1;
    bool connected = false;
    cqe_batch_t b;
    while (sfd < 0 || !connected) {
        int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
        CHECK(n > 0);
        for (int32_t i = 0; i < n; i++) {
            if (b.ud[i] == 10u) {
                CHECK(b.res[i] >= 0);
                sfd = b.res[i];
            } else if (b.ud[i] == 11u) {
                CHECK_EQ_I64(b.res[i], 0);
                connected = true;
            }
        }
    }

    CHECK_EQ_I64(sg_tcp_configure_accepted(sfd), 0);
    int32_t sslot = sg_file_register(ring, sfd);
    CHECK(sslot >= 0);

    /* 1a. Single-buffer send + PBUF_RING recv */
    const char *msg1 = "hello-seagull-tcp";
    uint32_t msg1_len = (uint32_t)strlen(msg1);
    int32_t tx1 = sg_tx_alloc(ring, false);
    CHECK(tx1 >= 0);
    CHECK_EQ_I64(sg_tx_write(ring, (uint16_t)tx1, 0u, csl(msg1, msg1_len)), msg1_len);

    CHECK_EQ_I64(sg_submit_recv(ring, SG_RING_MAIN, sslot, true, false, 12u), 0);
    CHECK_EQ_I64(sg_submit_send(ring, SG_RING_MAIN, cslot, true,
                                (uint16_t)tx1, 0u, msg1_len, 0u, 13u), 0);

    bool sent1 = false;
    uint8_t recv1[64];
    uint32_t recv1_got = 0u;
    while (!sent1 || recv1_got < msg1_len) {
        int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
        CHECK(n > 0);
        for (int32_t i = 0; i < n; i++) {
            if (b.ud[i] == 13u) {
                CHECK_EQ_I64(b.res[i], msg1_len);
                sent1 = true;
            } else if (b.ud[i] == 12u) {
                CHECK(b.res[i] > 0);
                CHECK((b.flags[i] & SG_CQE_F_BUFFER) != 0u);
                int32_t r = sg_rx_read(ring, b.bid[i], 0u,
                                       sl_u8(recv1 + recv1_got, (int64_t)b.res[i]));
                CHECK_EQ_I64(r, b.res[i]);
                recv1_got += (uint32_t)r;
                sg_rx_recycle(ring, b.bid[i]);
                if (recv1_got < msg1_len) {
                    CHECK_EQ_I64(sg_submit_recv(ring, SG_RING_MAIN, sslot, true, false, 12u), 0);
                }
            }
        }
    }
    CHECK_EQ_I64(recv1_got, msg1_len);
    CHECK(memcmp(recv1, msg1, msg1_len) == 0);
    sg_tx_free(ring, (uint16_t)tx1);

    /* 1b. Scatter-gather send_iov (MSG_MORE + 2 iovecs) + final flush byte */
    const char *part_a = "HDR:";
    const char *part_b = "BODY-12345";
    const char *part_c = "!";
    const char *expect = "HDR:BODY-12345!";
    uint32_t expect_len = (uint32_t)strlen(expect);

    int32_t txa = sg_tx_alloc(ring, false);
    int32_t txb = sg_tx_alloc(ring, false);
    int32_t txc = sg_tx_alloc(ring, false);
    CHECK(txa >= 0 && txb >= 0 && txc >= 0);
    CHECK_EQ_I64(sg_tx_write(ring, (uint16_t)txa, 0u, csl(part_a, 4)), 4);
    CHECK_EQ_I64(sg_tx_write(ring, (uint16_t)txb, 0u, csl(part_b, 10)), 10);
    CHECK_EQ_I64(sg_tx_write(ring, (uint16_t)txc, 0u, csl(part_c, 1)), 1);

    CHECK_EQ_I64(sg_tx_iov_reset(ring, (uint16_t)txa), 0);
    CHECK_EQ_I64(sg_tx_iov_push(ring, (uint16_t)txa, 0u, (uint16_t)txa, 0u, 4u), 0);
    CHECK_EQ_I64(sg_tx_iov_push(ring, (uint16_t)txa, 0u, (uint16_t)txb, 0u, 10u), 0);

    CHECK_EQ_I64(sg_submit_recv(ring, SG_RING_MAIN, sslot, true, false, 14u), 0);
    CHECK_EQ_I64(sg_submit_send_iov(ring, SG_RING_MAIN, cslot, true,
                                    (uint16_t)txa, SG_SEND_F_MORE, 15u), 0);
    CHECK_EQ_I64(sg_submit_send(ring, SG_RING_MAIN, cslot, true,
                                (uint16_t)txc, 0u, 1u, 0u, 16u), 0);

    bool sent_iov = false;
    bool sent_tail = false;
    uint8_t recv2[64];
    uint32_t recv2_got = 0u;
    while (!sent_iov || !sent_tail || recv2_got < expect_len) {
        int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
        CHECK(n > 0);
        for (int32_t i = 0; i < n; i++) {
            if (b.ud[i] == 15u) {
                CHECK_EQ_I64(b.res[i], 14);
                sent_iov = true;
            } else if (b.ud[i] == 16u) {
                CHECK_EQ_I64(b.res[i], 1);
                sent_tail = true;
            } else if (b.ud[i] == 14u) {
                CHECK(b.res[i] > 0);
                CHECK((b.flags[i] & SG_CQE_F_BUFFER) != 0u);
                int32_t r = sg_rx_read(ring, b.bid[i], 0u,
                                       sl_u8(recv2 + recv2_got, (int64_t)b.res[i]));
                CHECK_EQ_I64(r, b.res[i]);
                recv2_got += (uint32_t)r;
                sg_rx_recycle(ring, b.bid[i]);
                if (recv2_got < expect_len) {
                    CHECK_EQ_I64(sg_submit_recv(ring, SG_RING_MAIN, sslot, true, false, 14u), 0);
                }
            }
        }
    }
    CHECK_EQ_I64(recv2_got, expect_len);
    CHECK(memcmp(recv2, expect, expect_len) == 0);

    sg_tx_free(ring, (uint16_t)txa);
    sg_tx_free(ring, (uint16_t)txb);
    sg_tx_free(ring, (uint16_t)txc);
    CHECK_EQ_I64(sg_tx_small_in_use(ring), 0);

    CHECK_EQ_I64(sg_file_unregister(ring, (uint32_t)sslot), 0);
    CHECK_EQ_I64(sg_file_unregister(ring, (uint32_t)cslot), 0);
    CHECK_EQ_I64(sg_file_unregister(ring, (uint32_t)lslot), 0);
    sg_close_sync(sfd);
    sg_close_sync(cfd);
    sg_close_sync(lfd);
    printf("PASS test_tcp_loopback\n");
}

/* ---- Test 2: UDP / QUIC loopback (ECN=2 ECT0 + PKTINFO + UDP_GSO 3x600 burst) ---- */
static void test_udp_quic_loopback(uint64_t ring) {
    int32_t srv_fd = sg_udp_bind(SG_AF_V4, csl(LO_IP4, 4), 0u, false, true);
    CHECK(srv_fd >= 0);
    int32_t srv_port = sg_sock_local_port(srv_fd);
    CHECK(srv_port > 0);

    int32_t cli_fd = sg_udp_bind(SG_AF_V4, csl(LO_IP4, 4), 0u, false, true);
    CHECK(cli_fd >= 0);
    int32_t cli_port = sg_sock_local_port(cli_fd);
    CHECK(cli_port > 0);

    CHECK_EQ_I64(sg_submit_recvmsg(ring, SG_RING_MAIN, srv_fd, false, true, 20u), 0);

    /* 2a. Single datagram with ECN = 2 (ECT0) */
    const char *ping = "quic-ecn-ping";
    uint32_t ping_len = (uint32_t)strlen(ping);
    int32_t tx1 = sg_tx_alloc(ring, false);
    CHECK(tx1 >= 0);
    CHECK_EQ_I64(sg_tx_write(ring, (uint16_t)tx1, 0u, csl(ping, ping_len)), ping_len);
    CHECK_EQ_I64(sg_tx_set_dgram(ring, (uint16_t)tx1,
                                 SG_AF_V4, csl(LO_IP4, 4), (uint16_t)srv_port,
                                 SG_AF_NONE, csl(NULL, 0),
                                 2u, 0u), 0);
    CHECK_EQ_I64(sg_submit_sendmsg(ring, SG_RING_MAIN, cli_fd, false,
                                   (uint16_t)tx1, ping_len, 0u, 21u), 0);

    bool sent_ping = false;
    bool got_ping = false;
    cqe_batch_t b;
    while (!sent_ping || !got_ping) {
        int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
        CHECK(n > 0);
        for (int32_t i = 0; i < n; i++) {
            if (b.ud[i] == 21u) {
                CHECK_EQ_I64(b.res[i], ping_len);
                sent_ping = true;
            } else if (b.ud[i] == 20u) {
                CHECK(b.res[i] > 0);
                CHECK((b.flags[i] & SG_CQE_F_BUFFER) != 0u);
                uint8_t peer_ip[16];
                uint8_t local_ip[16];
                uint32_t fields[7];
                sg_sl_u32 sfields = {fields, 7};
                CHECK(sg_rx_parse_dgram(ring, b.bid[i], (uint32_t)b.res[i],
                                        sl_u8(peer_ip, 16), sl_u8(local_ip, 16), sfields));
                CHECK_EQ_I64(fields[0], SG_AF_V4);
                CHECK(memcmp(peer_ip, LO_IP4, 4) == 0);
                CHECK_EQ_I64(fields[1], cli_port);
                CHECK_EQ_I64(fields[2], SG_AF_V4);
                CHECK(memcmp(local_ip, LO_IP4, 4) == 0);
                CHECK_EQ_I64(fields[3], 2u); /* ECT(0) */
                CHECK_EQ_I64(fields[6], ping_len);

                uint8_t payload[64];
                CHECK_EQ_I64(sg_rx_read(ring, b.bid[i], fields[5],
                                        sl_u8(payload, (int64_t)fields[6])), ping_len);
                CHECK(memcmp(payload, ping, ping_len) == 0);

                sg_rx_recycle(ring, b.bid[i]);
                got_ping = true;
                if ((b.flags[i] & SG_CQE_F_MORE) == 0u) {
                    CHECK_EQ_I64(sg_submit_recvmsg(ring, SG_RING_MAIN, srv_fd, false, true, 20u), 0);
                }
            }
        }
    }
    sg_tx_free(ring, (uint16_t)tx1);

    /* 2b. UDP_GSO burst: gso_size = 600, len = 1800 -> 3 segments of 600 bytes */
    uint8_t gso_buf[1800];
    memset(gso_buf + 0,    0xA0, 600);
    memset(gso_buf + 600,  0xA1, 600);
    memset(gso_buf + 1200, 0xA2, 600);

    int32_t tx_gso = sg_tx_alloc(ring, true);
    CHECK(tx_gso >= 0);
    CHECK(sg_tx_capacity(ring, (uint16_t)tx_gso) >= 1800u);
    CHECK_EQ_I64(sg_tx_write(ring, (uint16_t)tx_gso, 0u, csl(gso_buf, 1800)), 1800);
    CHECK_EQ_I64(sg_tx_set_dgram(ring, (uint16_t)tx_gso,
                                 SG_AF_V4, csl(LO_IP4, 4), (uint16_t)srv_port,
                                 SG_AF_NONE, csl(NULL, 0),
                                 0u, 600u), 0);
    CHECK_EQ_I64(sg_submit_sendmsg(ring, SG_RING_MAIN, cli_fd, false,
                                   (uint16_t)tx_gso, 1800u, 0u, 22u), 0);

    bool sent_gso = false;
    bool recv_active = true;
    uint32_t got_bytes = 0u;
    uint32_t got_segments = 0u;
    uint8_t recv_gso[2048];
    while (!sent_gso || got_bytes < 1800u) {
        int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
        CHECK(n > 0);
        for (int32_t i = 0; i < n; i++) {
            if (b.ud[i] == 22u) {
                CHECK_EQ_I64(b.res[i], 1800);
                sent_gso = true;
            } else if (b.ud[i] == 20u) {
                CHECK(b.res[i] > 0);
                CHECK((b.flags[i] & SG_CQE_F_BUFFER) != 0u);
                uint8_t peer_ip[16];
                uint8_t local_ip[16];
                uint32_t fields[7];
                sg_sl_u32 sfields = {fields, 7};
                CHECK(sg_rx_parse_dgram(ring, b.bid[i], (uint32_t)b.res[i],
                                        sl_u8(peer_ip, 16), sl_u8(local_ip, 16), sfields));
                uint32_t gro_sz = fields[4];
                uint32_t po = fields[5];
                uint32_t pl = fields[6];
                CHECK(got_bytes + pl <= 1800u);
                CHECK_EQ_I64(sg_rx_read(ring, b.bid[i], po,
                                        sl_u8(recv_gso + got_bytes, (int64_t)pl)), pl);
                if (gro_sz > 0u) {
                    CHECK_EQ_I64(gro_sz, 600u);
                    got_segments += (pl + gro_sz - 1u) / gro_sz;
                } else {
                    CHECK_EQ_I64(pl, 600u);
                    got_segments += 1u;
                }
                got_bytes += pl;
                sg_rx_recycle(ring, b.bid[i]);
                if ((b.flags[i] & SG_CQE_F_MORE) == 0u) {
                    recv_active = false;
                    if (got_bytes < 1800u) {
                        CHECK_EQ_I64(sg_submit_recvmsg(ring, SG_RING_MAIN, srv_fd, false, true, 20u), 0);
                        recv_active = true;
                    }
                }
            }
        }
    }
    CHECK_EQ_I64(got_bytes, 1800u);
    CHECK_EQ_I64(got_segments, 3u);
    CHECK(memcmp(recv_gso, gso_buf, 1800) == 0);

    sg_tx_free(ring, (uint16_t)tx_gso);
    CHECK_EQ_I64(sg_tx_large_in_use(ring), 0);

    if (recv_active) {
        cancel_and_drain(ring, 20u, 23u);
    }
    sg_close_sync(srv_fd);
    sg_close_sync(cli_fd);
    printf("PASS test_udp_quic_loopback\n");
}

/* ---- Test 3: Zero-copy sg_submit_splice (file -> pipe -> TCP socket) ---- */
static void test_splice_file_to_tcp(uint64_t ring) {
    char path[128];
    snprintf(path, sizeof(path), "/tmp/sg_uring_splice_%d.bin", (int)getpid());
    sg_csl_u8 psl = csl(path, (int64_t)strlen(path));

    const uint32_t total = 16384u;
    uint8_t expected[16384];
    for (uint32_t i = 0; i < total; i++) {
        expected[i] = (uint8_t)((i * 31u + 7u) & 0xffu);
    }

    int32_t wfd = sg_file_open(psl, SG_OPEN_WRITE | SG_OPEN_CREATE | SG_OPEN_TRUNC, 0644u);
    CHECK(wfd >= 0);
    size_t written = 0u;
    while (written < total) {
        ssize_t n = write(wfd, expected + written, total - written);
        CHECK(n > 0);
        written += (size_t)n;
    }
    sg_close_sync(wfd);

    int32_t rfd = sg_file_open(psl, SG_OPEN_READ, 0u);
    CHECK(rfd >= 0);

    int32_t srv_fd = -1;
    int32_t cli_fd = -1;
    connect_tcp_pair(ring, &srv_fd, &cli_fd);

    CHECK_EQ_I64(sg_submit_recv(ring, SG_RING_MAIN, srv_fd, false, true, 30u), 0);
    CHECK_EQ_I64(sg_submit_splice(ring, SG_RING_MAIN, rfd, false, 0u,
                                  cli_fd, false, total, 31u, 32u), 0);

    bool got_mid = false;
    bool got_end = false;
    bool recv_active = true;
    uint8_t got_buf[16384];
    uint32_t got_len = 0u;
    cqe_batch_t b;
    while (!got_mid || !got_end || got_len < total) {
        int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
        CHECK(n > 0);
        for (int32_t i = 0; i < n; i++) {
            if (b.ud[i] == 31u) {
                CHECK_EQ_I64(b.res[i], total);
                got_mid = true;
            } else if (b.ud[i] == 32u) {
                CHECK_EQ_I64(b.res[i], total);
                got_end = true;
            } else if (b.ud[i] == 30u) {
                CHECK(b.res[i] > 0);
                CHECK((b.flags[i] & SG_CQE_F_BUFFER) != 0u);
                CHECK(got_len + (uint32_t)b.res[i] <= total);
                int32_t r = sg_rx_read(ring, b.bid[i], 0u,
                                       sl_u8(got_buf + got_len, (int64_t)b.res[i]));
                CHECK_EQ_I64(r, b.res[i]);
                got_len += (uint32_t)r;
                sg_rx_recycle(ring, b.bid[i]);
                if ((b.flags[i] & SG_CQE_F_MORE) == 0u) {
                    recv_active = false;
                    if (got_len < total) {
                        CHECK_EQ_I64(sg_submit_recv(ring, SG_RING_MAIN, srv_fd, false, true, 30u), 0);
                        recv_active = true;
                    }
                }
            }
        }
    }
    CHECK_EQ_I64(got_len, total);
    CHECK(memcmp(got_buf, expected, total) == 0);

    if (recv_active) {
        cancel_and_drain(ring, 30u, 33u);
    }
    sg_close_sync(srv_fd);
    sg_close_sync(cli_fd);
    sg_close_sync(rfd);
    CHECK_EQ_I64(sg_file_unlink(psl), 0);
    printf("PASS test_splice_file_to_tcp\n");
}

/* ---- Test 4: Async disk I/O (O_DIRECT fallback + DMA write/fsync/read) ---- */
static void test_async_disk_io(uint64_t ring) {
    char path[128];
    snprintf(path, sizeof(path), "/tmp/sg_uring_disk_%d.bin", (int)getpid());
    sg_csl_u8 psl = csl(path, (int64_t)strlen(path));

    int32_t fd = sg_file_open(psl,
                              SG_OPEN_READ | SG_OPEN_WRITE | SG_OPEN_CREATE |
                                  SG_OPEN_TRUNC | SG_OPEN_DIRECT | SG_OPEN_FALLBACK,
                              0644u);
    CHECK(fd >= 0);

    CHECK(sg_dma_capacity(ring) >= 4096u);
    int32_t dma_w = sg_dma_alloc(ring);
    int32_t dma_r = sg_dma_alloc(ring);
    CHECK(dma_w >= 0 && dma_r >= 0);
    CHECK_EQ_I64(sg_dma_in_use(ring), 2u);

    uint8_t src[4096];
    uint8_t dst[4096];
    memset(dst, 0, sizeof(dst));
    for (uint32_t i = 0; i < 4096u; i++) {
        src[i] = (uint8_t)((i * 17u + 3u) & 0xffu);
    }
    CHECK_EQ_I64(sg_dma_write(ring, (uint16_t)dma_w, 0u, csl(src, 4096)), 4096);

    cqe_batch_t b;
    CHECK_EQ_I64(sg_submit_disk_write(ring, SG_RING_MAIN, fd, false,
                                      (uint16_t)dma_w, 0u, 4096u, 40u), 0);
    int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
    CHECK_EQ_I64(n, 1);
    CHECK_EQ_I64(b.ud[0], 40u);
    CHECK_EQ_I64(b.res[0], 4096);

    CHECK_EQ_I64(sg_submit_fsync(ring, SG_RING_MAIN, fd, false, true, 41u), 0);
    n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
    CHECK_EQ_I64(n, 1);
    CHECK_EQ_I64(b.ud[0], 41u);
    CHECK_EQ_I64(b.res[0], 0);

    CHECK_EQ_I64(sg_submit_disk_read(ring, SG_RING_MAIN, fd, false,
                                     (uint16_t)dma_r, 0u, 4096u, 42u), 0);
    n = wait_cqes(ring, SG_RING_MAIN, 1u, 2000000000ULL, &b);
    CHECK_EQ_I64(n, 1);
    CHECK_EQ_I64(b.ud[0], 42u);
    CHECK_EQ_I64(b.res[0], 4096);

    CHECK_EQ_I64(sg_dma_read(ring, (uint16_t)dma_r, 0u, sl_u8(dst, 4096)), 4096);
    CHECK(memcmp(src, dst, 4096) == 0);

    sg_dma_free(ring, (uint16_t)dma_w);
    sg_dma_free(ring, (uint16_t)dma_r);
    CHECK_EQ_I64(sg_dma_in_use(ring), 0u);

    sg_close_sync(fd);
    CHECK_EQ_I64(sg_file_unlink(psl), 0);
    printf("PASS test_async_disk_io\n");
}

/* ---- Test 5: Multi-ring latency_ring wakeup on main_ring ---- */
static void test_latency_ring_wakeup(uint64_t ring) {
    CHECK(!sg_ring_has_cqes(ring, SG_RING_LATENCY));

    int p[2] = {-1, -1};
    CHECK_EQ_I64(pipe2(p, O_NONBLOCK | O_CLOEXEC), 0);

    /* Arm poll on latency_ring's fd inside main_ring */
    CHECK_EQ_I64(sg_arm_latency_poll(ring, 50u), 0);
    CHECK(sg_ring_submit(ring, SG_RING_MAIN) >= 0);

    /* Make pipe readable and submit poll_add on latency_ring */
    uint8_t byte = 0x5Au;
    CHECK_EQ_I64(write(p[1], &byte, 1), 1);
    CHECK_EQ_I64(sg_submit_poll_add(ring, SG_RING_LATENCY, p[0], POLLIN, false, 51u), 0);
    CHECK(sg_ring_submit(ring, SG_RING_LATENCY) >= 0);

    CHECK(sg_ring_has_cqes(ring, SG_RING_LATENCY));

    /* main_ring must wake up with the latency poll CQE */
    cqe_batch_t b;
    int32_t n = wait_cqes(ring, SG_RING_MAIN, 1u, 1000000000ULL, &b);
    CHECK(n >= 1);
    bool woke = false;
    for (int32_t i = 0; i < n; i++) {
        if (b.ud[i] == 50u) {
            CHECK(b.res[i] > 0);
            woke = true;
        }
    }
    CHECK(woke);

    /* Reap latency_ring completion and verify CQ becomes empty */
    n = wait_cqes(ring, SG_RING_LATENCY, 1u, 1000000000ULL, &b);
    CHECK_EQ_I64(n, 1);
    CHECK_EQ_I64(b.ud[0], 51u);
    CHECK((b.res[0] & POLLIN) != 0);
    CHECK(!sg_ring_has_cqes(ring, SG_RING_LATENCY));

    sg_close_sync(p[0]);
    sg_close_sync(p[1]);
    printf("PASS test_latency_ring_wakeup\n");
}

/* ---- Test 6: sg_ring_submit_and_wait ext_arg relative timeout (20 ms) ---- */
static void test_submit_and_wait_timeout(uint64_t ring) {
    cqe_batch_t b;
    uint64_t t0 = sg_now_ns();
    int32_t rc = wait_cqes(ring, SG_RING_MAIN, 1u, 20000000ULL, &b);
    uint64_t t1 = sg_now_ns();

    CHECK(rc == -ETIME || rc == 0);
    uint64_t elapsed_ms = (t1 - t0) / 1000000ULL;
    CHECK(elapsed_ms >= 10ULL && elapsed_ms < 1000ULL);
    printf("PASS test_submit_and_wait_timeout (%llu ms, rc=%d)\n",
           (unsigned long long)elapsed_ms, rc);
}

int main(void) {
    uint64_t ring = sg_ring_create(
        64u,       /* sq_entries */
        64u, 4096u,/* rx_count, rx_size */
        32u, 4096u,/* tx_small_count, tx_small_size */
        8u, 65536u,/* tx_large_count, tx_large_size */
        8u, 4096u, /* dma_count, dma_size */
        64u,       /* fixed_files_cap */
        true,      /* enable_latency_ring */
        false      /* enable_poll_ring */
    );
    CHECK(ring != 0u);
    CHECK_EQ_I64(sg_rx_buf_size(ring), 4096u);

    test_tcp_loopback(ring);
    test_udp_quic_loopback(ring);
    test_splice_file_to_tcp(ring);
    test_async_disk_io(ring);
    test_latency_ring_wakeup(ring);
    test_submit_and_wait_timeout(ring);

    sg_ring_destroy(ring);
    printf("ALL c_uring_test PASSED\n");
    return 0;
}
