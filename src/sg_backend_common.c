#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_ring_internal.h"

/* ---- Shared software CQE ring, RX free stack, and op pool for epoll & linux-aio ---- */

static int32_t cqe_q_init(sg_cqe_q_t *q, uint32_t min_cap) {
    uint32_t cap = sg_next_pow2_u32(min_cap < 256u ? 256u : min_cap);
    q->items = (sg_soft_cqe_t *)calloc(cap, sizeof(sg_soft_cqe_t));
    if (q->items == NULL) {
        return -ENOMEM;
    }
    q->cap = cap;
    q->mask = cap - 1u;
    q->head = 0u;
    q->tail = 0u;
    return 0;
}

static void cqe_q_destroy(sg_cqe_q_t *q) {
    free(q->items);
    memset(q, 0, sizeof(*q));
}

static bool cqe_q_grow(sg_cqe_q_t *q) {
    uint32_t new_cap = q->cap * 2u;
    if (new_cap == 0u || new_cap > (1u << 20)) {
        return false;
    }
    sg_soft_cqe_t *n = (sg_soft_cqe_t *)calloc(new_cap, sizeof(sg_soft_cqe_t));
    if (n == NULL) {
        return false;
    }
    uint32_t count = q->tail - q->head;
    for (uint32_t i = 0; i < count; i++) {
        n[i] = q->items[(q->head + i) & q->mask];
    }
    free(q->items);
    q->items = n;
    q->cap = new_cap;
    q->mask = new_cap - 1u;
    q->head = 0u;
    q->tail = count;
    return true;
}

int32_t sg_soft_init(sg_shard_ring_t *s, uint32_t sq_entries) {
    uint32_t qcap = sg_next_pow2_u32(sq_entries < 256u ? 512u : sq_entries * 4u);
    for (uint32_t i = 0; i < SG_NUM_RINGS; i++) {
        int32_t rc = cqe_q_init(&s->cqe_q[i], qcap);
        if (rc < 0) {
            return rc;
        }
    }

    uint32_t ocap = (sq_entries < 256u) ? 1024u : (sq_entries * 4u);
    if (ocap > 65536u) {
        ocap = 65536u;
    }
    s->ops = (sg_pending_op_t *)calloc(ocap, sizeof(sg_pending_op_t));
    s->op_free = (uint32_t *)malloc(ocap * sizeof(uint32_t));
    if (s->ops == NULL || s->op_free == NULL) {
        return -ENOMEM;
    }
    s->op_cap = ocap;
    for (uint32_t i = 0; i < ocap; i++) {
        s->ops[i].gen = 1u;
        s->op_free[i] = ocap - 1u - i;
    }
    s->op_free_top = ocap;

    if (s->rx_total > 0u) {
        s->rx_free = (uint16_t *)malloc(s->rx_total * sizeof(uint16_t));
        s->rx_used = (uint8_t *)calloc(s->rx_total, sizeof(uint8_t));
        if (s->rx_free == NULL || s->rx_used == NULL) {
            return -ENOMEM;
        }
        for (uint32_t i = 0; i < s->rx_total; i++) {
            s->rx_free[i] = (uint16_t)(s->rx_total - 1u - i);
        }
        s->rx_free_top = s->rx_total;
    }
    return 0;
}

void sg_soft_destroy(sg_shard_ring_t *s) {
    for (uint32_t i = 0; i < SG_NUM_RINGS; i++) {
        cqe_q_destroy(&s->cqe_q[i]);
    }
    free(s->ops);
    free(s->op_free);
    free(s->rx_free);
    free(s->rx_used);
    s->ops = NULL;
    s->op_free = NULL;
    s->rx_free = NULL;
    s->rx_used = NULL;
    s->op_cap = 0u;
    s->op_free_top = 0u;
    s->rx_free_top = 0u;
}

int32_t sg_resolve_fd(sg_shard_ring_t *s, int32_t fd, bool is_fixed) {
    if (s == NULL || fd < 0) {
        return -EINVAL;
    }
    if (!is_fixed) {
        return fd;
    }
    uint32_t slot = (uint32_t)fd;
    if (slot >= s->fixed_files_cap || s->file_slot_used[slot] == 0u || s->file_raw_fds[slot] < 0) {
        return -EBADF;
    }
    return s->file_raw_fds[slot];
}

int32_t sg_rx_pop_free(sg_shard_ring_t *s) {
    if (s == NULL || s->rx_free_top == 0u) {
        return -ENOBUFS;
    }
    uint16_t id = s->rx_free[--s->rx_free_top];
    s->rx_used[id] = 1u;
    return (int32_t)id;
}

void sg_rx_push_free(sg_shard_ring_t *s, uint16_t rx_id) {
    if (s == NULL || rx_id >= s->rx_total || s->rx_used == NULL || s->rx_used[rx_id] == 0u) {
        return;
    }
    s->rx_used[rx_id] = 0u;
    s->rx_free[s->rx_free_top++] = rx_id;
}

uint32_t sg_normalize_target_ring(const sg_shard_ring_t *s, uint32_t target_ring) {
    if (target_ring == SG_RING_LATENCY && s->enable_latency_ring) {
        return SG_RING_LATENCY;
    }
    if (target_ring == SG_RING_POLL && s->enable_poll_ring) {
        return SG_RING_POLL;
    }
    return SG_RING_MAIN;
}

bool sg_cqe_push(sg_shard_ring_t *s, uint32_t target_ring,
                 uint64_t ud, int32_t res, uint32_t flags, uint16_t bid) {
    if (s == NULL || target_ring >= SG_NUM_RINGS) {
        return false;
    }
    sg_cqe_q_t *q = &s->cqe_q[target_ring];
    if ((q->tail - q->head) >= q->cap) {
        if (!cqe_q_grow(q)) {
            return false;
        }
    }
    sg_soft_cqe_t *c = &q->items[q->tail & q->mask];
    c->ud = ud;
    c->res = res;
    c->flags = flags;
    c->bid = bid;
    c->_pad = 0u;
    q->tail++;

    /* Glommio latency-ring wakeup contract: notify armed main_ring poll */
    if (target_ring == SG_RING_LATENCY && s->latency_poll_armed) {
        uint64_t lat_ud = s->latency_poll_ud;
        s->latency_poll_armed = false;
        (void)sg_cqe_push(s, SG_RING_MAIN, lat_ud, POLLIN, 0u, 0u);
    }
    return true;
}

uint32_t sg_cqe_count(const sg_shard_ring_t *s, uint32_t target_ring) {
    if (s == NULL || target_ring >= SG_NUM_RINGS) {
        return 0u;
    }
    return s->cqe_q[target_ring].tail - s->cqe_q[target_ring].head;
}

int32_t sg_cqe_pop_batch(sg_shard_ring_t *s, uint32_t target_ring,
                         sg_sl_u64 out_ud, sg_sl_i32 out_res,
                         sg_sl_u32 out_flags, sg_sl_u16 out_bid) {
    if (s == NULL || target_ring >= SG_NUM_RINGS) {
        return -EINVAL;
    }
    if (out_ud.len < 0 || out_res.len < 0 || out_flags.len < 0 || out_bid.len < 0) {
        return -EINVAL;
    }
    int64_t max_n = out_ud.len;
    if (out_res.len < max_n) max_n = out_res.len;
    if (out_flags.len < max_n) max_n = out_flags.len;
    if (out_bid.len < max_n) max_n = out_bid.len;
    if (max_n == 0) {
        return 0;
    }
    if (out_ud.data == NULL || out_res.data == NULL ||
        out_flags.data == NULL || out_bid.data == NULL) {
        return -EINVAL;
    }
    if (max_n > INT32_MAX) {
        max_n = INT32_MAX;
    }

    sg_cqe_q_t *q = &s->cqe_q[target_ring];
    int32_t count = 0;
    while (q->head != q->tail && count < (int32_t)max_n) {
        const sg_soft_cqe_t *c = &q->items[q->head & q->mask];
        out_ud.data[count] = c->ud;
        out_res.data[count] = c->res;
        out_flags.data[count] = c->flags;
        out_bid.data[count] = c->bid;
        q->head++;
        count++;
    }
    return count;
}

int32_t sg_op_alloc(sg_shard_ring_t *s) {
    if (s == NULL || s->op_free_top == 0u) {
        return -EAGAIN;
    }
    uint32_t idx = s->op_free[--s->op_free_top];
    uint32_t gen = s->ops[idx].gen;
    memset(&s->ops[idx], 0, sizeof(sg_pending_op_t));
    s->ops[idx].gen = (gen == 0u) ? 1u : gen;
    s->ops[idx].active = 1u;
    s->ops[idx].fd = -1;
    s->ops[idx].file_fd = -1;
    return (int32_t)idx;
}

void sg_op_free(sg_shard_ring_t *s, uint32_t idx) {
    if (s == NULL || idx >= s->op_cap || s->ops[idx].active == 0u) {
        return;
    }
    uint32_t next_gen = s->ops[idx].gen + 1u;
    if (next_gen == 0u) next_gen = 1u;
    s->ops[idx].active = 0u;
    s->ops[idx].in_kernel = 0u;
    s->ops[idx].zombie = 0u;
    s->ops[idx].kind = SG_OP_NONE;
    s->ops[idx].gen = next_gen;
    s->op_free[s->op_free_top++] = idx;
}

int32_t sg_op_find_ud(const sg_shard_ring_t *s, uint64_t target_ud) {
    if (s == NULL) {
        return -1;
    }
    for (uint32_t i = 0; i < s->op_cap; i++) {
        if (s->ops[i].active && !s->ops[i].zombie && s->ops[i].user_data == target_ud) {
            return (int32_t)i;
        }
    }
    return -1;
}

/* ---- Shared non-blocking execution of socket / splice / poll operations ---- */

static int32_t exec_recvmsg_burst(sg_shard_ring_t *s, sg_pending_op_t *op, bool *out_rearm) {
    uint32_t name_stride = (uint32_t)s->recvmsg_tmpl.msg_namelen;
    uint32_t ctrl_stride = (uint32_t)s->recvmsg_tmpl.msg_controllen;
    uint32_t header_len = (uint32_t)sizeof(struct io_uring_recvmsg_out) + name_stride + ctrl_stride;
    if (header_len >= s->rx_size) {
        sg_cqe_push(s, op->target_ring, op->user_data, -EINVAL, 0u, 0u);
        *out_rearm = false;
        return 0;
    }
    uint32_t payload_cap = s->rx_size - header_len;
    uint32_t max_burst = op->multishot ? 16u : 1u;
    uint32_t delivered = 0u;

    for (uint32_t iter = 0; iter < max_burst; iter++) {
        int32_t rx_id = sg_rx_pop_free(s);
        if (rx_id < 0) {
            if (delivered == 0u) {
                sg_cqe_push(s, op->target_ring, op->user_data, -ENOBUFS, 0u, 0u);
                *out_rearm = false;
                return 0;
            }
            /* Re-arm so next readiness cycle retries once buffers are recycled */
            *out_rearm = (op->multishot != 0u);
            return 0;
        }

        uint8_t *base = s->rx_arena + (size_t)rx_id * (size_t)s->rx_size;
        uint8_t *name_ptr = base + sizeof(struct io_uring_recvmsg_out);
        uint8_t *ctrl_ptr = name_ptr + name_stride;
        uint8_t *data_ptr = base + header_len;

        struct iovec iov;
        iov.iov_base = data_ptr;
        iov.iov_len = payload_cap;

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = name_ptr;
        msg.msg_namelen = (socklen_t)name_stride;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1u;
        msg.msg_control = ctrl_ptr;
        msg.msg_controllen = ctrl_stride;

        ssize_t n;
        do {
            n = recvmsg(op->fd, &msg, MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);

        if (n < 0) {
            int err = errno;
            sg_rx_push_free(s, (uint16_t)rx_id);
            if (err == EAGAIN || err == EWOULDBLOCK) {
                *out_rearm = true;
                return (delivered > 0u) ? 0 : 1;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            *out_rearm = false;
            return 0;
        }

        struct io_uring_recvmsg_out out_hdr;
        out_hdr.namelen = (uint32_t)msg.msg_namelen;
        out_hdr.controllen = (uint32_t)msg.msg_controllen;
        out_hdr.payloadlen = (uint32_t)n;
        out_hdr.flags = (uint32_t)msg.msg_flags;
        memcpy(base, &out_hdr, sizeof(out_hdr));

        uint32_t raw_len = header_len + (uint32_t)n;
        uint32_t cqe_flags = SG_CQE_F_BUFFER | (op->multishot ? SG_CQE_F_MORE : 0u);
        sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)raw_len, cqe_flags, (uint16_t)rx_id);
        delivered++;
    }

    *out_rearm = (op->multishot != 0u);
    return 0;
}

static int32_t exec_splice_step(sg_shard_ring_t *s, sg_pending_op_t *op, bool *out_rearm) {
    /* Stage 1: pull from file into shard pipe if nothing buffered in pipe yet */
    if (op->splice_pipe_rem == 0u) {
        loff_t off = (loff_t)op->file_off;
        ssize_t n_in;
        do {
            n_in = splice(op->file_fd, &off, s->splice_pipe[1], NULL,
                          (size_t)op->len, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        } while (n_in < 0 && errno == EINTR);

        if (n_in < 0) {
            int err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK) {
                op->poll_mask = POLLOUT;
                *out_rearm = true;
                return 1;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            *out_rearm = false;
            return 0;
        }
        if (n_in == 0) {
            sg_cqe_push(s, op->target_ring, op->splice_mid_ud, 0, 0u, 0u);
            sg_cqe_push(s, op->target_ring, op->user_data, 0, 0u, 0u);
            *out_rearm = false;
            return 0;
        }
        sg_cqe_push(s, op->target_ring, op->splice_mid_ud, (int32_t)n_in, 0u, 0u);
        op->file_off = (uint64_t)off;
        op->splice_pipe_rem = (uint32_t)n_in;
    }

    /* Stage 2: drain buffered pipe bytes into socket */
    while (op->splice_pipe_rem > 0u) {
        ssize_t n_out;
        do {
            n_out = splice(s->splice_pipe[0], NULL, op->fd, NULL,
                           (size_t)op->splice_pipe_rem, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        } while (n_out < 0 && errno == EINTR);

        if (n_out < 0) {
            int err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK) {
                op->poll_mask = POLLOUT;
                *out_rearm = true;
                return 1;
            }
            /* Discard any remaining bytes in shared pipe on hard socket error */
            uint8_t drain_buf[4096];
            while (op->splice_pipe_rem > 0u) {
                size_t chunk = (op->splice_pipe_rem < sizeof(drain_buf))
                                   ? op->splice_pipe_rem
                                   : sizeof(drain_buf);
                ssize_t dr = read(s->splice_pipe[0], drain_buf, chunk);
                if (dr <= 0) break;
                op->splice_pipe_rem -= (uint32_t)dr;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            *out_rearm = false;
            return 0;
        }
        if (n_out == 0) {
            break;
        }
        op->splice_pipe_rem -= (uint32_t)n_out;
        op->splice_sent += (uint32_t)n_out;
    }

    sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)op->splice_sent, 0u, 0u);
    *out_rearm = false;
    return 0;
}

int32_t sg_exec_net_op(sg_shard_ring_t *s, sg_pending_op_t *op,
                       uint32_t revents, bool from_poll, bool *out_rearm) {
    *out_rearm = false;

    switch (op->kind) {
    case SG_OP_POLL_ADD: {
        if (!from_poll) {
            struct pollfd pfd;
            pfd.fd = op->fd;
            pfd.events = (short)op->poll_mask;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, 0);
            if (pr > 0 && pfd.revents != 0) {
                revents = (uint32_t)(uint16_t)pfd.revents;
            } else {
                *out_rearm = true;
                return 1;
            }
        }
        uint32_t cfl = op->multishot ? SG_CQE_F_MORE : 0u;
        sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)revents, cfl, 0u);
        *out_rearm = (op->multishot != 0u);
        return 0;
    }

    case SG_OP_ACCEPT: {
        int cfd;
        do {
            cfd = accept4(op->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        } while (cfd < 0 && errno == EINTR);
        if (cfd < 0) {
            int err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK) {
                op->poll_mask = POLLIN;
                *out_rearm = true;
                return 1;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            *out_rearm = false;
            return 0;
        }
        uint32_t cfl = op->multishot ? SG_CQE_F_MORE : 0u;
        sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)cfd, cfl, 0u);
        *out_rearm = (op->multishot != 0u);
        return 0;
    }

    case SG_OP_CONNECT: {
        if (!op->connect_started) {
            op->connect_started = 1u;
            const struct sockaddr *sa = (const struct sockaddr *)&s->connect_addrs[op->connect_addr_idx];
            int rc;
            do {
                rc = connect(op->fd, sa, op->connect_addr_len);
            } while (rc < 0 && errno == EINTR);
            if (rc == 0) {
                sg_cqe_push(s, op->target_ring, op->user_data, 0, 0u, 0u);
                return 0;
            }
            int err = errno;
            if (err == EINPROGRESS || err == EALREADY) {
                op->poll_mask = POLLOUT;
                *out_rearm = true;
                return 1;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            return 0;
        }
        int so_err = 0;
        socklen_t slen = (socklen_t)sizeof(so_err);
        if (getsockopt(op->fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0) {
            so_err = errno;
        }
        sg_cqe_push(s, op->target_ring, op->user_data, -so_err, 0u, 0u);
        return 0;
    }

    case SG_OP_RECV: {
        int32_t rx_id = sg_rx_pop_free(s);
        if (rx_id < 0) {
            sg_cqe_push(s, op->target_ring, op->user_data, -ENOBUFS, 0u, 0u);
            return 0;
        }
        uint8_t *buf = s->rx_arena + (size_t)rx_id * (size_t)s->rx_size;
        ssize_t n;
        do {
            n = recv(op->fd, buf, (size_t)s->rx_size, MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            int err = errno;
            sg_rx_push_free(s, (uint16_t)rx_id);
            if (err == EAGAIN || err == EWOULDBLOCK) {
                op->poll_mask = POLLIN;
                *out_rearm = true;
                return 1;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            return 0;
        }
        if (n == 0) {
            /* EOF: match io_uring (no CQE_F_BUFFER when res == 0) */
            sg_rx_push_free(s, (uint16_t)rx_id);
            sg_cqe_push(s, op->target_ring, op->user_data, 0, 0u, 0u);
            return 0;
        }
        uint32_t cfl = SG_CQE_F_BUFFER | (op->multishot ? SG_CQE_F_MORE : 0u);
        sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)n, cfl, (uint16_t)rx_id);
        *out_rearm = (op->multishot != 0u);
        return 0;
    }

    case SG_OP_RECVMSG:
        return exec_recvmsg_burst(s, op, out_rearm);

    case SG_OP_SEND: {
        uint8_t *base = NULL;
        uint32_t cap = 0u;
        if (!sg_resolve_tx_buf(s, op->tx_id, &base, &cap, NULL) ||
            op->offset > cap || op->len > cap - op->offset) {
            sg_cqe_push(s, op->target_ring, op->user_data, -EINVAL, 0u, 0u);
            return 0;
        }
        int mflags = MSG_NOSIGNAL | MSG_DONTWAIT |
                     (((op->send_flags & SG_SEND_F_MORE) != 0u) ? MSG_MORE : 0);
        ssize_t n;
        do {
            n = send(op->fd, base + op->offset, (size_t)op->len, mflags);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            int err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK) {
                op->poll_mask = POLLOUT;
                *out_rearm = true;
                return 1;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            return 0;
        }
        sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)n, 0u, 0u);
        return 0;
    }

    case SG_OP_SEND_IOV: {
        sg_tx_desc_t *desc = NULL;
        if (!sg_resolve_tx_buf(s, op->tx_id, NULL, NULL, &desc) ||
            desc->iov_count == 0u || desc->iov_count > SG_MAX_IOV) {
            sg_cqe_push(s, op->target_ring, op->user_data, -EINVAL, 0u, 0u);
            return 0;
        }
        memset(&desc->msg, 0, sizeof(desc->msg));
        desc->msg.msg_iov = desc->iov;
        desc->msg.msg_iovlen = desc->iov_count;
        int mflags = MSG_NOSIGNAL | MSG_DONTWAIT |
                     (((op->send_flags & SG_SEND_F_MORE) != 0u) ? MSG_MORE : 0);
        ssize_t n;
        do {
            n = sendmsg(op->fd, &desc->msg, mflags);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            int err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK) {
                op->poll_mask = POLLOUT;
                *out_rearm = true;
                return 1;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            return 0;
        }
        sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)n, 0u, 0u);
        return 0;
    }

    case SG_OP_SENDMSG: {
        uint8_t *base = NULL;
        uint32_t cap = 0u;
        sg_tx_desc_t *desc = NULL;
        if (!sg_resolve_tx_buf(s, op->tx_id, &base, &cap, &desc) || op->len > cap) {
            sg_cqe_push(s, op->target_ring, op->user_data, -EINVAL, 0u, 0u);
            return 0;
        }
        desc->iov[0].iov_base = base;
        desc->iov[0].iov_len = op->len;
        desc->iov_count = 1u;
        desc->msg.msg_iov = desc->iov;
        desc->msg.msg_iovlen = 1u;
        desc->msg.msg_flags = 0;
        int mflags = MSG_NOSIGNAL | MSG_DONTWAIT |
                     (((op->send_flags & SG_SEND_F_MORE) != 0u) ? MSG_MORE : 0);
        ssize_t n;
        do {
            n = sendmsg(op->fd, &desc->msg, mflags);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            int err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK) {
                op->poll_mask = POLLOUT;
                *out_rearm = true;
                return 1;
            }
            sg_cqe_push(s, op->target_ring, op->user_data, -err, 0u, 0u);
            return 0;
        }
        sg_cqe_push(s, op->target_ring, op->user_data, (int32_t)n, 0u, 0u);
        return 0;
    }

    case SG_OP_SPLICE:
        return exec_splice_step(s, op, out_rearm);

    default:
        sg_cqe_push(s, op->target_ring, op->user_data, -EINVAL, 0u, 0u);
        return 0;
    }
}
