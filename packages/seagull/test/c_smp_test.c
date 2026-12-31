#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_smp.h"

#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            abort();                                                             \
        }                                                                        \
    } while (0)

static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void fill_pattern(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t x = seed ^ 0x9E3779B9u;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        buf[i] = (uint8_t)(x & 0xFFu);
    }
}

/* -------------------------------------------------------------------------
 * Test 1: Single-threaded wrap-around, ring-full -EAGAIN, -EMSGSIZE
 * non-destructive peek, exact payload round-trip of 1..2048-byte messages.
 * ------------------------------------------------------------------------- */
static void test_single_threaded_ring(void) {
    /* Invalid creation arguments */
    CHECK(sg_smp_create(0, 4096) == 0);
    CHECK(sg_smp_create(2, 2048) == 0);
    CHECK(sg_smp_create(2, 5000) == 0);

    /* Minimum 4096-byte ring: full (-EAGAIN), wrap sentinel at exact last 4 bytes, -EMSGSIZE */
    uint64_t mesh = sg_smp_create(2, 4096);
    CHECK(mesh != 0);
    CHECK(!sg_smp_has_pending(mesh, 0));
    CHECK(!sg_smp_has_pending(mesh, 1));

    uint8_t send_buf[4096];
    uint8_t recv_buf[4096];
    sg_sl_u8 rsl = { recv_buf, (int64_t)sizeof(recv_buf) };

    /* Empty pop returns 0 */
    CHECK(sg_smp_pop_from(mesh, 0, 1, rsl) == 0);

    /* Invalid payload sizes return -EINVAL */
    CHECK(sg_smp_push(mesh, 0, 1, (sg_csl_u8){ send_buf, 0 }, false) == -EINVAL);
    CHECK(sg_smp_push(mesh, 0, 1, (sg_csl_u8){ NULL, 10 }, false) == -EINVAL);
    CHECK(sg_smp_push(mesh, 0, 1, (sg_csl_u8){ send_buf, 4096 }, false) == -EINVAL);
    CHECK(sg_smp_push(mesh, 0, 1, (sg_csl_u8){ send_buf, 2045 }, false) == -EINVAL);

    /* Fill 4096-byte ring with 60-byte payloads (each frame = 64 bytes -> 64 messages = 4096) */
    int pushed = 0;
    for (int i = 0; i < 128; i++) {
        fill_pattern(send_buf, 60, (uint32_t)(i + 1));
        int32_t rc = sg_smp_push(mesh, 0, 1, (sg_csl_u8){ send_buf, 60 }, false);
        if (rc == -EAGAIN) {
            break;
        }
        CHECK(rc == 0);
        pushed++;
    }
    CHECK(pushed == 64);
    CHECK(sg_smp_has_pending(mesh, 1));

    /* Test -EMSGSIZE non-destructive peek with 0-byte and 59-byte buffers */
    CHECK(sg_smp_pop_from(mesh, 0, 1, (sg_sl_u8){ NULL, 0 }) == -EMSGSIZE);
    CHECK(sg_smp_pop_from(mesh, 0, 1, (sg_sl_u8){ recv_buf, 59 }) == -EMSGSIZE);
    CHECK(sg_smp_has_pending(mesh, 1));

    /* Drain all 64 messages and verify exact bytes */
    for (int i = 0; i < pushed; i++) {
        int32_t n = sg_smp_pop_from(mesh, 0, 1, rsl);
        CHECK(n == 60);
        fill_pattern(send_buf, 60, (uint32_t)(i + 1));
        CHECK(memcmp(recv_buf, send_buf, 60) == 0);
    }
    CHECK(sg_smp_pop_from(mesh, 0, 1, rsl) == 0);
    CHECK(!sg_smp_has_pending(mesh, 1));

    /*
     * Position tail at exact offset 4092 (only 4 bytes left before end of ring),
     * then push a 100-byte message so wrap sentinel lands in [4092..4095] and
     * message lands at [0..104). Verify -EMSGSIZE across the wrap sentinel!
     */
    fill_pattern(send_buf, 2044, 0x1111u);
    CHECK(sg_smp_push(mesh, 0, 1, (sg_csl_u8){ send_buf, 2044 }, false) == 0); /* 0..2048 */
    CHECK(sg_smp_pop_from(mesh, 0, 1, rsl) == 2044);
    CHECK(memcmp(recv_buf, send_buf, 2044) == 0);

    fill_pattern(send_buf, 2040, 0x2222u);
    CHECK(sg_smp_push(mesh, 0, 1, (sg_csl_u8){ send_buf, 2040 }, false) == 0); /* 2048..4092 */
    CHECK(sg_smp_pop_from(mesh, 0, 1, rsl) == 2040);
    CHECK(memcmp(recv_buf, send_buf, 2040) == 0);

    /* Now head == tail == 4092 (4 bytes remaining to end of ring) */
    fill_pattern(send_buf, 100, 0x3333u);
    CHECK(sg_smp_push(mesh, 0, 1, (sg_csl_u8){ send_buf, 100 }, false) == 0);
    CHECK(sg_smp_has_pending(mesh, 1));
    CHECK(sg_smp_pop_from(mesh, 0, 1, (sg_sl_u8){ recv_buf, 99 }) == -EMSGSIZE);
    CHECK(sg_smp_has_pending(mesh, 1));
    CHECK(sg_smp_pop_from(mesh, 0, 1, (sg_sl_u8){ recv_buf, 100 }) == 100);
    CHECK(memcmp(recv_buf, send_buf, 100) == 0);
    CHECK(sg_smp_pop_from(mesh, 0, 1, rsl) == 0);

    sg_smp_destroy(mesh);

    /*
     * Exact payload round-trip for every length from 1 byte to 2048 bytes
     * on an 8192-byte ring (wraps > 250 times across all 4-byte alignments).
     */
    mesh = sg_smp_create(2, 8192);
    CHECK(mesh != 0);

    for (uint32_t len = 1u; len <= 2048u; len++) {
        fill_pattern(send_buf, len, len * 31u + 7u);
        CHECK(sg_smp_push(mesh, 0, 1, (sg_csl_u8){ send_buf, (int64_t)len }, false) == 0);
        if (len > 1u && (len % 257u) == 0u) {
            CHECK(sg_smp_pop_from(mesh, 0, 1, (sg_sl_u8){ recv_buf, (int64_t)(len - 1u) }) == -EMSGSIZE);
        }
        int32_t got = sg_smp_pop_from(mesh, 0, 1, rsl);
        CHECK(got == (int32_t)len);
        CHECK(memcmp(recv_buf, send_buf, len) == 0);
    }
    CHECK(!sg_smp_has_pending(mesh, 1));
    sg_smp_destroy(mesh);

    printf("[PASS] test_single_threaded_ring\n");
}

/* -------------------------------------------------------------------------
 * Test 2: 4-shard multi-threaded all-to-all SPSC stress test
 * 10,000 variable-length messages per shard pair = 120,000 messages total.
 * ------------------------------------------------------------------------- */
#define STRESS_SHARDS 4u
#define STRESS_MSGS_PER_PAIR 10000u

typedef struct {
    uint32_t src;
    uint32_t dst;
    uint32_t seq;
    uint32_t payload_len;
    uint64_t checksum;
} stress_hdr;

typedef struct {
    uint64_t mesh;
    uint32_t shard_id;
} stress_arg;

static void *stress_shard_fn(void *arg) {
    stress_arg *sa = (stress_arg *)arg;
    const uint64_t mesh = sa->mesh;
    const uint32_t me = sa->shard_id;

    uint32_t sent[STRESS_SHARDS] = { 0 };
    uint32_t recvd[STRESS_SHARDS] = { 0 };
    uint64_t total_sent = 0;
    uint64_t total_recvd = 0;
    const uint64_t target = (uint64_t)(STRESS_SHARDS - 1u) * (uint64_t)STRESS_MSGS_PER_PAIR;

    uint8_t tx_buf[1024];
    uint8_t rx_buf[1024];

    while (total_sent < target || total_recvd < target) {
        bool progressed = false;

        /* Push to all peers */
        for (uint32_t dst = 0u; dst < STRESS_SHARDS; dst++) {
            if (dst == me || sent[dst] >= STRESS_MSGS_PER_PAIR) {
                continue;
            }
            uint32_t seq = sent[dst];
            uint32_t plen = 1u + ((seq * 73u + me * 19u + dst * 7u) % 512u);
            uint32_t total_len = (uint32_t)sizeof(stress_hdr) + plen;

            uint8_t *body = tx_buf + sizeof(stress_hdr);
            fill_pattern(body, plen, (me << 24) ^ (dst << 16) ^ seq);

            stress_hdr h;
            h.src = me;
            h.dst = dst;
            h.seq = seq;
            h.payload_len = plen;
            h.checksum = fnv1a_64(body, plen);
            memcpy(tx_buf, &h, sizeof(h));

            int32_t rc = sg_smp_push(mesh, me, dst,
                                     (sg_csl_u8){ tx_buf, (int64_t)total_len },
                                     (seq & 15u) == 15u);
            if (rc == 0) {
                sent[dst]++;
                total_sent++;
                progressed = true;
            } else {
                CHECK(rc == -EAGAIN);
            }
        }

        /* Drain from all peers */
        for (uint32_t src = 0u; src < STRESS_SHARDS; src++) {
            if (src == me || recvd[src] >= STRESS_MSGS_PER_PAIR) {
                continue;
            }
            for (int burst = 0; burst < 16; burst++) {
                int32_t n = sg_smp_pop_from(mesh, src, me, (sg_sl_u8){ rx_buf, (int64_t)sizeof(rx_buf) });
                if (n == 0) {
                    break;
                }
                CHECK(n > (int32_t)sizeof(stress_hdr));

                stress_hdr h;
                memcpy(&h, rx_buf, sizeof(h));
                CHECK(h.src == src);
                CHECK(h.dst == me);
                CHECK(h.seq == recvd[src]);
                CHECK((int32_t)(sizeof(stress_hdr) + h.payload_len) == n);

                const uint8_t *body = rx_buf + sizeof(stress_hdr);
                CHECK(fnv1a_64(body, h.payload_len) == h.checksum);

                recvd[src]++;
                total_recvd++;
                progressed = true;
            }
        }

        if (!progressed) {
            sched_yield();
        }
    }

    for (uint32_t peer = 0u; peer < STRESS_SHARDS; peer++) {
        if (peer == me) {
            continue;
        }
        CHECK(sent[peer] == STRESS_MSGS_PER_PAIR);
        CHECK(recvd[peer] == STRESS_MSGS_PER_PAIR);
        CHECK(sg_smp_pop_from(mesh, peer, me, (sg_sl_u8){ rx_buf, (int64_t)sizeof(rx_buf) }) == 0);
    }

    return NULL;
}

static void test_all_to_all_spsc_stress(void) {
    uint64_t mesh = sg_smp_create(STRESS_SHARDS, 16384);
    CHECK(mesh != 0);

    pthread_t threads[STRESS_SHARDS];
    stress_arg args[STRESS_SHARDS];

    for (uint32_t i = 0u; i < STRESS_SHARDS; i++) {
        args[i].mesh = mesh;
        args[i].shard_id = i;
        CHECK(pthread_create(&threads[i], NULL, stress_shard_fn, &args[i]) == 0);
    }
    for (uint32_t i = 0u; i < STRESS_SHARDS; i++) {
        CHECK(pthread_join(threads[i], NULL) == 0);
    }

    sg_smp_destroy(mesh);
    printf("[PASS] test_all_to_all_spsc_stress (120,000 messages across 4x3 rings)\n");
}

/* -------------------------------------------------------------------------
 * Test 3: Eventfd sleeping-flag wakeup coalescing test
 * ------------------------------------------------------------------------- */
typedef struct {
    uint64_t mesh;
    uint32_t rounds;
    _Atomic uint32_t ready;
} sleeper_arg;

static void *sleeper_thread_fn(void *arg) {
    sleeper_arg *sa = (sleeper_arg *)arg;
    const uint64_t mesh = sa->mesh;
    const int efd = sg_smp_eventfd(mesh, 1u);
    CHECK(efd >= 0);

    uint8_t buf[64];
    uint32_t expected_seq = 0u;

    while (expected_seq < sa->rounds) {
        int32_t n = sg_smp_pop_from(mesh, 0u, 1u, (sg_sl_u8){ buf, (int64_t)sizeof(buf) });
        if (n > 0) {
            CHECK(n == (int32_t)sizeof(uint32_t));
            uint32_t seq = 0u;
            memcpy(&seq, buf, sizeof(seq));
            CHECK(seq == expected_seq);
            expected_seq++;
            continue;
        }

        if (sg_smp_prepare_sleep(mesh, 1u)) {
            atomic_store_explicit(&sa->ready, expected_seq + 1u, memory_order_release);
            struct pollfd pfd = { .fd = efd, .events = POLLIN, .revents = 0 };
            int prc = poll(&pfd, 1, 5000);
            CHECK(prc == 1);
            CHECK((pfd.revents & POLLIN) != 0);
            sg_smp_mark_awake(mesh, 1u);
            CHECK(sg_smp_drain_eventfd(mesh, 1u) == 0);
        }
    }
    return NULL;
}

static void test_eventfd_coalescing(void) {
    uint64_t mesh = sg_smp_create(2, 8192);
    CHECK(mesh != 0);

    const int efd1 = sg_smp_eventfd(mesh, 1u);
    CHECK(efd1 >= 0);

    /* Part A: Awake shard avoids all eventfd writes */
    uint32_t payload = 42u;
    for (int i = 0; i < 100; i++) {
        CHECK(sg_smp_push(mesh, 0u, 1u,
                          (sg_csl_u8){ (const uint8_t *)&payload, (int64_t)sizeof(payload) },
                          true) == 0);
    }
    CHECK(sg_smp_wakes_issued(mesh, 1u) == 0u);
    CHECK(sg_smp_wakes_avoided(mesh, 1u) == 100u);

    struct pollfd pfd = { .fd = efd1, .events = POLLIN, .revents = 0 };
    CHECK(poll(&pfd, 1, 0) == 0); /* Zero eventfd writes when awake */

    /* Part B: prepare_sleep returns false when inbound messages are pending */
    CHECK(!sg_smp_prepare_sleep(mesh, 1u));

    /* Drain all 100 messages */
    uint8_t rx[64];
    for (int i = 0; i < 100; i++) {
        CHECK(sg_smp_pop_from(mesh, 0u, 1u, (sg_sl_u8){ rx, (int64_t)sizeof(rx) }) == (int32_t)sizeof(payload));
    }
    CHECK(!sg_smp_has_pending(mesh, 1u));

    /* Part C: Coalescing multiple wakes while shard is sleeping */
    CHECK(sg_smp_prepare_sleep(mesh, 1u));
    CHECK(sg_smp_wake(mesh, 1u) == 1); /* First wake writes eventfd */
    CHECK(sg_smp_wake(mesh, 1u) == 0); /* Coalesced */
    CHECK(sg_smp_wake(mesh, 1u) == 0); /* Coalesced */
    CHECK(sg_smp_wakes_issued(mesh, 1u) == 1u);
    CHECK(sg_smp_wakes_avoided(mesh, 1u) == 102u);

    pfd.revents = 0;
    CHECK(poll(&pfd, 1, 100) == 1);
    CHECK((pfd.revents & POLLIN) != 0);
    CHECK(sg_smp_drain_eventfd(mesh, 1u) == 0);
    CHECK(sg_smp_drain_eventfd(mesh, 1u) == 0); /* Idempotent on empty EFD_NONBLOCK */
    pfd.revents = 0;
    CHECK(poll(&pfd, 1, 0) == 0);

    /* Part D: Multi-threaded sleep/wake via poll(eventfd) with zero lost wakeups */
    sleeper_arg sa = { .mesh = mesh, .rounds = 200u };
    atomic_init(&sa.ready, 0u);
    pthread_t sleeper;
    CHECK(pthread_create(&sleeper, NULL, sleeper_thread_fn, &sa) == 0);

    for (uint32_t r = 0u; r < sa.rounds; r++) {
        /* Wait on even rounds until sleeper has entered sleep to force real eventfd wakes */
        if ((r & 1u) == 0u) {
            while (atomic_load_explicit(&sa.ready, memory_order_acquire) < r + 1u) {
                sched_yield();
            }
        }
        while (sg_smp_push(mesh, 0u, 1u,
                           (sg_csl_u8){ (const uint8_t *)&r, (int64_t)sizeof(r) },
                           true) == -EAGAIN) {
            sched_yield();
        }
    }

    CHECK(pthread_join(sleeper, NULL) == 0);
    CHECK(sg_smp_wakes_issued(mesh, 1u) >= 101u); /* 1 from Part C + >= 100 even rounds */
    CHECK(sg_smp_wakes_avoided(mesh, 1u) >= 102u);

    sg_smp_destroy(mesh);
    printf("[PASS] test_eventfd_coalescing\n");
}

/* -------------------------------------------------------------------------
 * Test 4: Multi-threaded `alien` MPSC test
 * 4 foreign threads concurrently push 1,000 messages each into shard 0.
 * ------------------------------------------------------------------------- */
#define ALIEN_THREADS 4u
#define ALIEN_MSGS_PER_THREAD 1000u

typedef struct {
    uint32_t tid;
    uint32_t seq;
    uint32_t payload_len;
    uint64_t checksum;
} alien_hdr;

typedef struct {
    uint64_t mesh;
    uint32_t tid;
} alien_prod_arg;

static void *alien_producer_fn(void *arg) {
    alien_prod_arg *pa = (alien_prod_arg *)arg;
    uint8_t buf[512];

    for (uint32_t seq = 0u; seq < ALIEN_MSGS_PER_THREAD; seq++) {
        uint32_t plen = 1u + ((seq * 29u + pa->tid * 13u) % 256u);
        uint8_t *body = buf + sizeof(alien_hdr);
        fill_pattern(body, plen, (pa->tid << 20) ^ seq ^ 0xA11E0000u);

        alien_hdr h;
        h.tid = pa->tid;
        h.seq = seq;
        h.payload_len = plen;
        h.checksum = fnv1a_64(body, plen);
        memcpy(buf, &h, sizeof(h));

        while (sg_alien_push(pa->mesh, 0u,
                             (sg_csl_u8){ buf, (int64_t)(sizeof(alien_hdr) + plen) }) == -EAGAIN) {
            sched_yield();
        }
    }
    return NULL;
}

static void test_alien_mpsc(void) {
    uint64_t mesh = sg_smp_create(2, 8192);
    CHECK(mesh != 0);

    const int efd0 = sg_smp_eventfd(mesh, 0u);
    CHECK(efd0 >= 0);

    pthread_t producers[ALIEN_THREADS];
    alien_prod_arg args[ALIEN_THREADS];
    for (uint32_t i = 0u; i < ALIEN_THREADS; i++) {
        args[i].mesh = mesh;
        args[i].tid = i;
        CHECK(pthread_create(&producers[i], NULL, alien_producer_fn, &args[i]) == 0);
    }

    uint32_t expected_seq[ALIEN_THREADS] = { 0 };
    uint32_t total_recvd = 0u;
    const uint32_t total_target = ALIEN_THREADS * ALIEN_MSGS_PER_THREAD;
    uint8_t rx[512];

    while (total_recvd < total_target) {
        int32_t n = sg_alien_pop(mesh, 0u, (sg_sl_u8){ rx, (int64_t)sizeof(rx) });
        if (n > 0) {
            CHECK(n > (int32_t)sizeof(alien_hdr));
            alien_hdr h;
            memcpy(&h, rx, sizeof(h));
            CHECK(h.tid < ALIEN_THREADS);
            CHECK(h.seq == expected_seq[h.tid]);
            CHECK((int32_t)(sizeof(alien_hdr) + h.payload_len) == n);
            CHECK(fnv1a_64(rx + sizeof(alien_hdr), h.payload_len) == h.checksum);

            expected_seq[h.tid]++;
            total_recvd++;
            continue;
        }
        CHECK(n == 0);

        if (sg_smp_prepare_sleep(mesh, 0u)) {
            struct pollfd pfd = { .fd = efd0, .events = POLLIN, .revents = 0 };
            int prc = poll(&pfd, 1, 5000);
            CHECK(prc == 1);
            CHECK((pfd.revents & POLLIN) != 0);
            sg_smp_mark_awake(mesh, 0u);
            CHECK(sg_smp_drain_eventfd(mesh, 0u) == 0);
        }
    }

    for (uint32_t i = 0u; i < ALIEN_THREADS; i++) {
        CHECK(pthread_join(producers[i], NULL) == 0);
        CHECK(expected_seq[i] == ALIEN_MSGS_PER_THREAD);
    }
    CHECK(sg_alien_pop(mesh, 0u, (sg_sl_u8){ rx, (int64_t)sizeof(rx) }) == 0);
    CHECK(!sg_smp_has_pending(mesh, 0u));

    sg_smp_destroy(mesh);
    printf("[PASS] test_alien_mpsc (4,000 messages from 4 concurrent foreign threads)\n");
}

int main(void) {
    test_single_threaded_ring();
    test_all_to_all_spsc_stress();
    test_eventfd_coalescing();
    test_alien_mpsc();
    printf("ALL SMP TESTS PASSED\n");
    return 0;
}
