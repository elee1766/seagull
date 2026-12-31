#include "sg_net.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static inline int32_t neg_errno(void) {
    int e = errno;
    return e > 0 ? -(int32_t)e : -EIO;
}

static bool is_ipv6_unspec(const uint8_t ip[16]) {
    uint8_t acc = 0;
    for (int i = 0; i < 16; i++) {
        acc |= ip[i];
    }
    return acc == 0;
}

static int32_t build_sockaddr(uint8_t family, sg_csl_u8 ip, uint16_t port,
                              struct sockaddr_storage *ss, socklen_t *out_len,
                              int *out_af, bool *out_v6_unspec) {
    memset(ss, 0, sizeof(*ss));
    *out_v6_unspec = false;

    if (family == SG_AF_V4) {
        if (ip.data == NULL || ip.len < 4) {
            return -EINVAL;
        }
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        memcpy(&sin->sin_addr, ip.data, 4);
        *out_len = (socklen_t)sizeof(*sin);
        *out_af = AF_INET;
        return 0;
    }

    if (family == SG_AF_V6) {
        if (ip.data == NULL || ip.len < 16) {
            return -EINVAL;
        }
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        memcpy(&sin6->sin6_addr, ip.data, 16);
        *out_len = (socklen_t)sizeof(*sin6);
        *out_af = AF_INET6;
        *out_v6_unspec = is_ipv6_unspec(ip.data);
        return 0;
    }

    return -EAFNOSUPPORT;
}

static int apply_ipv4_quic_opts(int fd) {
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)) < 0) {
        return -1;
    }
    if (setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof(one)) < 0) {
        return -1;
    }
#ifdef IP_PMTUDISC_PROBE
    int pmtu = IP_PMTUDISC_PROBE;
    if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu)) < 0) {
        pmtu = IP_PMTUDISC_DO;
        if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu)) < 0) {
            return -1;
        }
    }
#else
    int pmtu = IP_PMTUDISC_DO;
    if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu)) < 0) {
        return -1;
    }
#endif
    return 0;
}

static int apply_ipv6_quic_opts(int fd) {
    int one = 1;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one)) < 0) {
        return -1;
    }
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof(one)) < 0) {
        return -1;
    }
#ifdef IPV6_PMTUDISC_PROBE
    int pmtu = IPV6_PMTUDISC_PROBE;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &pmtu, sizeof(pmtu)) < 0) {
        pmtu = IPV6_PMTUDISC_DO;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &pmtu, sizeof(pmtu)) < 0) {
            return -1;
        }
    }
#else
    int pmtu = IPV6_PMTUDISC_DO;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &pmtu, sizeof(pmtu)) < 0) {
        return -1;
    }
#endif
    return 0;
}

int32_t sg_tcp_listen(uint8_t family, sg_csl_u8 ip, uint16_t port,
                      int32_t backlog, bool reuseport, bool fastopen) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    int af = 0;
    bool v6_unspec = false;

    int32_t rc = build_sockaddr(family, ip, port, &ss, &slen, &af, &v6_unspec);
    if (rc < 0) {
        return rc;
    }

    int fd = socket(af, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return neg_errno();
    }

    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0) {
        goto err;
    }
    if (reuseport) {
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) {
            goto err;
        }
    }
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0) {
        goto err;
    }
    if (v6_unspec) {
        int zero = 0;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) < 0) {
            goto err;
        }
    }

    if (bind(fd, (const struct sockaddr *)&ss, slen) < 0) {
        goto err;
    }

    if (fastopen) {
#ifdef TCP_FASTOPEN
        int qlen = 256;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN, &qlen, sizeof(qlen));
#endif
    }

    int bl = backlog > 0 ? backlog : SOMAXCONN;
    if (listen(fd, bl) < 0) {
        goto err;
    }

    return (int32_t)fd;

err: {
    int32_t err = neg_errno();
    (void)close(fd);
    return err;
}
}

int32_t sg_tcp_socket(uint8_t family) {
    int af = 0;
    if (family == SG_AF_V4) {
        af = AF_INET;
    } else if (family == SG_AF_V6) {
        af = AF_INET6;
    } else {
        return -EAFNOSUPPORT;
    }

    int fd = socket(af, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return neg_errno();
    }

    int one = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0) {
        int32_t err = neg_errno();
        (void)close(fd);
        return err;
    }

    return (int32_t)fd;
}

int32_t sg_tcp_configure_accepted(int32_t fd) {
    if (fd < 0) {
        return -EBADF;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return neg_errno();
    }
    if ((flags & O_NONBLOCK) == 0) {
        if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            return neg_errno();
        }
    }

    int one = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) < 0) {
        return neg_errno();
    }

    return 0;
}

int32_t sg_udp_bind(uint8_t family, sg_csl_u8 ip, uint16_t port,
                    bool reuseport, bool quic_opts) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    int af = 0;
    bool v6_unspec = false;

    int32_t rc = build_sockaddr(family, ip, port, &ss, &slen, &af, &v6_unspec);
    if (rc < 0) {
        return rc;
    }

    int fd = socket(af, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return neg_errno();
    }

    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0) {
        goto err;
    }
    if (reuseport) {
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) {
            goto err;
        }
    }
    if (v6_unspec) {
        int zero = 0;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) < 0) {
            goto err;
        }
    }

    if (quic_opts) {
        if (family == SG_AF_V4) {
            if (apply_ipv4_quic_opts(fd) < 0) {
                goto err;
            }
        } else {
            if (apply_ipv6_quic_opts(fd) < 0) {
                goto err;
            }
            if (v6_unspec) {
                if (apply_ipv4_quic_opts(fd) < 0) {
                    goto err;
                }
            }
        }
#ifdef UDP_GRO
        (void)setsockopt(fd, SOL_UDP, UDP_GRO, &one, sizeof(one));
#endif
    }

    if (bind(fd, (const struct sockaddr *)&ss, slen) < 0) {
        goto err;
    }

    return (int32_t)fd;

err: {
    int32_t err = neg_errno();
    (void)close(fd);
    return err;
}
}

int32_t sg_udp_attach_cid_filter(int32_t fd, uint32_t shard_count, uint32_t cid_byte_offset) {
    if (fd < 0) {
        return -EBADF;
    }
    if (shard_count == 0 || cid_byte_offset >= 65535u) {
        return -EINVAL;
    }

    if (shard_count == 1) {
        struct sock_filter code[] = {
            BPF_STMT(BPF_RET | BPF_K, 0),
        };
        struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(code) / sizeof(code[0])),
            .filter = code,
        };
        if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &prog, sizeof(prog)) < 0) {
            return neg_errno();
        }
        return 0;
    }

    /*
     * On SO_ATTACH_REUSEPORT_CBPF for UDP sockets, packet offset 0 is byte 0 of
     * the UDP payload and BPF_LEN is the UDP payload length.
     *
     * Logic:
     *   if (len <= cid_byte_offset) return 0;
     *   b0 = payload[0];
     *   if ((b0 & 0x80) != 0)       return SKF_AD_RXHASH % shard_count;
     *   return payload[cid_byte_offset] % shard_count;
     */
    struct sock_filter code[] = {
        /* 0 */ BPF_STMT(BPF_LD  | BPF_W   | BPF_LEN, 0),
        /* 1 */ BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K,   cid_byte_offset, 1, 0),
        /* 2 */ BPF_STMT(BPF_RET | BPF_K,             0),
        /* 3 */ BPF_STMT(BPF_LD  | BPF_B   | BPF_ABS, 0),
        /* 4 */ BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,  0x80u, 0, 3),
        /* 5 */ BPF_STMT(BPF_LD  | BPF_W   | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_RXHASH)),
        /* 6 */ BPF_STMT(BPF_ALU | BPF_MOD | BPF_K,   shard_count),
        /* 7 */ BPF_STMT(BPF_RET | BPF_A,             0),
        /* 8 */ BPF_STMT(BPF_LD  | BPF_B   | BPF_ABS, cid_byte_offset),
        /* 9 */ BPF_STMT(BPF_ALU | BPF_MOD | BPF_K,   shard_count),
        /* 10 */ BPF_STMT(BPF_RET | BPF_A,            0),
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(code) / sizeof(code[0])),
        .filter = code,
    };

    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &prog, sizeof(prog)) < 0) {
        return neg_errno();
    }

    return 0;
}

int32_t sg_sock_local_port(int32_t fd) {
    if (fd < 0) {
        return -EBADF;
    }

    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t slen = sizeof(ss);

    if (getsockname(fd, (struct sockaddr *)&ss, &slen) < 0) {
        return neg_errno();
    }

    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
        return (int32_t)ntohs(sin->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
        return (int32_t)ntohs(sin6->sin6_port);
    }

    return -EAFNOSUPPORT;
}

int32_t sg_sock_peer_addr(int32_t fd, sg_sl_u8 out_ip, sg_sl_u16 out_port) {
    if (fd < 0) {
        return -EBADF;
    }
    if (out_ip.data == NULL || out_ip.len < 16 || out_port.data == NULL || out_port.len < 1) {
        return -EINVAL;
    }

    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t slen = sizeof(ss);

    if (getpeername(fd, (struct sockaddr *)&ss, &slen) < 0) {
        return neg_errno();
    }

    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&ss;
        memset(out_ip.data, 0, 16);
        memcpy(out_ip.data, &sin->sin_addr, 4);
        out_port.data[0] = ntohs(sin->sin_port);
        return (int32_t)SG_AF_V4;
    }
    if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&ss;
        memcpy(out_ip.data, &sin6->sin6_addr, 16);
        out_port.data[0] = ntohs(sin6->sin6_port);
        return (int32_t)SG_AF_V6;
    }

    return -EAFNOSUPPORT;
}

void sg_close_sync(int32_t fd) {
    if (fd >= 0) {
        (void)close(fd);
    }
}
