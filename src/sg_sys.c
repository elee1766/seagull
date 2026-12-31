#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "sg_sys.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__GLIBC__)
#include <execinfo.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* ---- Monotonic clock (vDSO CLOCK_MONOTONIC) ---- */

uint64_t sg_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* ---- Hardware topology & Glommio-style Placement ---- */

int32_t sg_cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n <= 0) {
        return 1;
    }
    if (n > INT32_MAX) {
        return INT32_MAX;
    }
    return (int32_t)n;
}

typedef struct {
    int32_t cpu_id;
    int32_t pkg_id;
    int32_t core_id;
    int32_t pkg_idx;
    int32_t core_idx_in_pkg;
    int32_t smt_rank;
} sg_cpu_topo_t;

static bool sg_read_sysfs_i32(const char *path, int32_t *out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char buf[64];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1u);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) {
        return false;
    }
    buf[n] = '\0';
    char *end = NULL;
    errno = 0;
    long val = strtol(buf, &end, 10);
    if (errno != 0 || end == buf || val < INT32_MIN || val > INT32_MAX) {
        return false;
    }
    *out = (int32_t)val;
    return true;
}

static bool sg_parse_cpu_dir_name(const char *name, int32_t *out_id) {
    if (name[0] != 'c' || name[1] != 'p' || name[2] != 'u') {
        return false;
    }
    const char *p = name + 3;
    if (*p < '0' || *p > '9') {
        return false;
    }
    long val = 0;
    while (*p != '\0') {
        if (*p < '0' || *p > '9') {
            return false;
        }
        val = val * 10 + (*p - '0');
        if (val > INT32_MAX) {
            return false;
        }
        p++;
    }
    *out_id = (int32_t)val;
    return true;
}

static int sg_cmp_i32(int32_t a, int32_t b) {
    return (a > b) - (a < b);
}

static int sg_cmp_topo_canonical(const void *pa, const void *pb) {
    const sg_cpu_topo_t *a = (const sg_cpu_topo_t *)pa;
    const sg_cpu_topo_t *b = (const sg_cpu_topo_t *)pb;
    int c = sg_cmp_i32(a->pkg_id, b->pkg_id);
    if (c != 0) return c;
    c = sg_cmp_i32(a->core_id, b->core_id);
    if (c != 0) return c;
    return sg_cmp_i32(a->cpu_id, b->cpu_id);
}

static int sg_cmp_topo_spread(const void *pa, const void *pb) {
    const sg_cpu_topo_t *a = (const sg_cpu_topo_t *)pa;
    const sg_cpu_topo_t *b = (const sg_cpu_topo_t *)pb;
    int c = sg_cmp_i32(a->smt_rank, b->smt_rank);
    if (c != 0) return c;
    c = sg_cmp_i32(a->core_idx_in_pkg, b->core_idx_in_pkg);
    if (c != 0) return c;
    c = sg_cmp_i32(a->pkg_idx, b->pkg_idx);
    if (c != 0) return c;
    return sg_cmp_i32(a->cpu_id, b->cpu_id);
}

static int sg_cmp_topo_pack(const void *pa, const void *pb) {
    const sg_cpu_topo_t *a = (const sg_cpu_topo_t *)pa;
    const sg_cpu_topo_t *b = (const sg_cpu_topo_t *)pb;
    int c = sg_cmp_i32(a->pkg_idx, b->pkg_idx);
    if (c != 0) return c;
    c = sg_cmp_i32(a->smt_rank, b->smt_rank);
    if (c != 0) return c;
    c = sg_cmp_i32(a->core_idx_in_pkg, b->core_idx_in_pkg);
    if (c != 0) return c;
    return sg_cmp_i32(a->cpu_id, b->cpu_id);
}

static int sg_cmp_topo_cpu_id(const void *pa, const void *pb) {
    const sg_cpu_topo_t *a = (const sg_cpu_topo_t *)pa;
    const sg_cpu_topo_t *b = (const sg_cpu_topo_t *)pb;
    return sg_cmp_i32(a->cpu_id, b->cpu_id);
}

static int sg_discover_topology(sg_cpu_topo_t **out_list, size_t *out_count) {
    sg_cpu_topo_t *list = NULL;
    size_t count = 0;
    size_t cap = 0;

    cpu_set_t allowed;
    bool has_affinity = false;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) == 0 && CPU_COUNT(&allowed) > 0) {
        has_affinity = true;
    }

    DIR *dir = opendir("/sys/devices/system/cpu");
    if (dir != NULL) {
        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            int32_t cpu_id = 0;
            if (!sg_parse_cpu_dir_name(ent->d_name, &cpu_id)) {
                continue;
            }
            if (has_affinity && cpu_id < CPU_SETSIZE && !CPU_ISSET((size_t)cpu_id, &allowed)) {
                continue;
            }

            char path[256];
            int32_t online = 1;
            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/online", cpu_id);
            if (sg_read_sysfs_i32(path, &online) && online == 0) {
                continue;
            }

            int32_t pkg_id = 0;
            snprintf(path, sizeof(path),
                     "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", cpu_id);
            if (!sg_read_sysfs_i32(path, &pkg_id) || pkg_id < 0) {
                pkg_id = 0;
            }

            int32_t core_id = cpu_id;
            snprintf(path, sizeof(path),
                     "/sys/devices/system/cpu/cpu%d/topology/core_id", cpu_id);
            if (!sg_read_sysfs_i32(path, &core_id) || core_id < 0) {
                core_id = cpu_id;
            }

            if (count == cap) {
                size_t new_cap = (cap == 0) ? 64u : cap * 2u;
                sg_cpu_topo_t *grown = (sg_cpu_topo_t *)realloc(list, new_cap * sizeof(*list));
                if (grown == NULL) {
                    free(list);
                    closedir(dir);
                    return -ENOMEM;
                }
                list = grown;
                cap = new_cap;
            }
            list[count].cpu_id = cpu_id;
            list[count].pkg_id = pkg_id;
            list[count].core_id = core_id;
            list[count].pkg_idx = 0;
            list[count].core_idx_in_pkg = 0;
            list[count].smt_rank = 0;
            count++;
        }
        closedir(dir);
    }

    /* Fallback when sysfs is unavailable or yields no usable CPUs. */
    if (count == 0) {
        int32_t n = sg_cpu_count();
        list = (sg_cpu_topo_t *)calloc((size_t)n, sizeof(*list));
        if (list == NULL) {
            return -ENOMEM;
        }
        for (int32_t i = 0; i < n; i++) {
            list[i].cpu_id = i;
            list[i].pkg_id = 0;
            list[i].core_id = i;
        }
        count = (size_t)n;
    }

    qsort(list, count, sizeof(*list), sg_cmp_topo_canonical);

    int32_t pkg_idx = -1;
    int32_t core_idx = -1;
    int32_t smt_rank = 0;
    for (size_t i = 0; i < count; i++) {
        if (i == 0 || list[i].pkg_id != list[i - 1].pkg_id) {
            pkg_idx++;
            core_idx = 0;
            smt_rank = 0;
        } else if (list[i].core_id != list[i - 1].core_id) {
            core_idx++;
            smt_rank = 0;
        } else {
            smt_rank++;
        }
        list[i].pkg_idx = pkg_idx;
        list[i].core_idx_in_pkg = core_idx;
        list[i].smt_rank = smt_rank;
    }

    *out_list = list;
    *out_count = count;
    return 0;
}

int32_t sg_resolve_placement(uint32_t policy, uint32_t shard_count, sg_sl_i32 out_cpus) {
    if (out_cpus.len < 0) {
        return -EINVAL;
    }
    if (policy != SG_PLACE_UNBOUND && policy != SG_PLACE_FIXED &&
        policy != SG_PLACE_MAX_SPREAD && policy != SG_PLACE_MAX_PACK) {
        return -EINVAL;
    }

    uint64_t want = shard_count;
    if (want > (uint64_t)out_cpus.len) {
        want = (uint64_t)out_cpus.len;
    }
    if (want > (uint64_t)INT32_MAX) {
        want = (uint64_t)INT32_MAX;
    }
    uint32_t count = (uint32_t)want;
    if (count == 0) {
        return 0;
    }
    if (out_cpus.data == NULL) {
        return -EINVAL;
    }

    if (policy == SG_PLACE_UNBOUND) {
        for (uint32_t i = 0; i < count; i++) {
            out_cpus.data[i] = -1;
        }
        return (int32_t)count;
    }

    sg_cpu_topo_t *topo = NULL;
    size_t ncpus = 0;
    int rc = sg_discover_topology(&topo, &ncpus);
    if (rc < 0) {
        return rc;
    }

    if (policy == SG_PLACE_MAX_SPREAD) {
        qsort(topo, ncpus, sizeof(*topo), sg_cmp_topo_spread);
    } else if (policy == SG_PLACE_MAX_PACK) {
        qsort(topo, ncpus, sizeof(*topo), sg_cmp_topo_pack);
    } else {
        qsort(topo, ncpus, sizeof(*topo), sg_cmp_topo_cpu_id);
    }

    for (uint32_t i = 0; i < count; i++) {
        out_cpus.data[i] = topo[i % ncpus].cpu_id;
    }

    free(topo);
    return (int32_t)count;
}

int32_t sg_pin_thread(int32_t cpu_id) {
    if (cpu_id < 0) {
        return 0;
    }
    if (cpu_id < CPU_SETSIZE) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET((size_t)cpu_id, &set);
        int rc = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
        return (rc == 0) ? 0 : -rc;
    }
    size_t ncpus = (size_t)cpu_id + 1u;
    size_t sz = CPU_ALLOC_SIZE(ncpus);
    cpu_set_t *set = CPU_ALLOC(ncpus);
    if (set == NULL) {
        return -ENOMEM;
    }
    CPU_ZERO_S(sz, set);
    CPU_SET_S((size_t)cpu_id, sz, set);
    int rc = pthread_setaffinity_np(pthread_self(), sz, set);
    CPU_FREE(set);
    return (rc == 0) ? 0 : -rc;
}

/* ---- Signals (SIGINT / SIGTERM graceful shutdown) ---- */

int32_t sg_block_shutdown_signals(void) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    int rc = pthread_sigmask(SIG_BLOCK, &mask, NULL);
    return (rc == 0) ? 0 : -rc;
}

int32_t sg_signalfd_create(void) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    return (int32_t)fd;
}

int32_t sg_signalfd_drain(int32_t sfd) {
    if (sfd < 0) {
        return -EBADF;
    }
    struct signalfd_siginfo si;
    ssize_t n;
    do {
        n = read(sfd, &si, sizeof(si));
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -errno;
    }
    if ((size_t)n != sizeof(si)) {
        return -EIO;
    }
    return (int32_t)si.ssi_signo;
}

/* ---- Direct / async file open & metadata ---- */

static int32_t sg_copy_path(sg_csl_u8 path, char *buf, size_t buf_cap) {
    if (path.data == NULL || path.len <= 0) {
        return -EINVAL;
    }
    if ((uint64_t)path.len >= buf_cap) {
        return -ENAMETOOLONG;
    }
    if (memchr(path.data, '\0', (size_t)path.len) != NULL) {
        return -EINVAL;
    }
    memcpy(buf, path.data, (size_t)path.len);
    buf[path.len] = '\0';
    return 0;
}

int32_t sg_file_open(sg_csl_u8 path, uint32_t flags_mask, uint32_t mode) {
    char path_buf[PATH_MAX];
    int32_t rc = sg_copy_path(path, path_buf, sizeof(path_buf));
    if (rc < 0) {
        return rc;
    }

    bool want_read = (flags_mask & SG_OPEN_READ) != 0;
    bool want_write = (flags_mask & SG_OPEN_WRITE) != 0;
    int oflags = O_CLOEXEC;
    if (want_read && want_write) {
        oflags |= O_RDWR;
    } else if (want_write) {
        oflags |= O_WRONLY;
    } else {
        oflags |= O_RDONLY;
    }

    if ((flags_mask & SG_OPEN_CREATE) != 0) {
        oflags |= O_CREAT;
    }
    if ((flags_mask & SG_OPEN_TRUNC) != 0) {
        oflags |= O_TRUNC;
    }
    if ((flags_mask & SG_OPEN_DIRECT) != 0) {
        oflags |= O_DIRECT;
    }

    mode_t open_mode = 0;
    if ((oflags & O_CREAT) != 0) {
        open_mode = (mode == 0) ? (mode_t)0644 : (mode_t)(mode & 07777u);
    }

    int fd;
    do {
        fd = open(path_buf, oflags, open_mode);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0 &&
        (flags_mask & SG_OPEN_DIRECT) != 0 &&
        (flags_mask & SG_OPEN_FALLBACK) != 0 &&
        errno == EINVAL) {
        int fallback_flags = oflags & ~O_DIRECT;
        do {
            fd = open(path_buf, fallback_flags, open_mode);
        } while (fd < 0 && errno == EINTR);
    }

    if (fd < 0) {
        return -errno;
    }
    return (int32_t)fd;
}

int64_t sg_file_size(int32_t fd) {
    if (fd < 0) {
        return -EBADF;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        return -(int64_t)errno;
    }
    return (int64_t)st.st_size;
}

int32_t sg_file_truncate(int32_t fd, uint64_t len) {
    if (fd < 0) {
        return -EBADF;
    }
    if (len > (uint64_t)INT64_MAX) {
        return -EINVAL;
    }
    int rc;
    do {
        rc = ftruncate(fd, (off_t)len);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        return -errno;
    }
    return 0;
}

int32_t sg_file_unlink(sg_csl_u8 path) {
    char path_buf[PATH_MAX];
    int32_t rc = sg_copy_path(path, path_buf, sizeof(path_buf));
    if (rc < 0) {
        return rc;
    }
    if (unlink(path_buf) != 0) {
        return -errno;
    }
    return 0;
}

/* ---- Reactor Stall Detector (Seastar-style watchdog) ---- */

typedef struct sg_stall_shard {
    _Alignas(64) _Atomic uint64_t turn_start_ns;
    _Atomic uint64_t last_reported_turn;
    _Atomic uint32_t active_group;
    _Atomic uint32_t active_slot;
    _Atomic uint32_t stall_count;
    _Atomic uint32_t registered;
    pthread_t        thread;
} sg_stall_shard_t;

_Static_assert(_Alignof(sg_stall_shard_t) == 64, "sg_stall_shard_t must be 64-byte aligned");
_Static_assert((sizeof(sg_stall_shard_t) % 64) == 0, "sg_stall_shard_t size must be a multiple of 64");

typedef struct sg_stall_detector {
    sg_stall_shard_t *shards;
    uint32_t          num_shards;
    uint64_t          threshold_ns;
    uint64_t          poll_ns;
    bool              capture_backtrace;
    _Atomic uint32_t  stop;
    pthread_t         watchdog;
} sg_stall_detector_t;

static pthread_once_t   g_stall_sig_once = PTHREAD_ONCE_INIT;
static _Atomic uint32_t g_stall_bt_busy = 0;

static void sg_stall_sigusr2_handler(int signo) {
    (void)signo;
    uint32_t expected = 0;
    if (!atomic_compare_exchange_strong_explicit(
            &g_stall_bt_busy, &expected, 1u,
            memory_order_acquire, memory_order_relaxed)) {
        return;
    }
#if defined(__GLIBC__)
    void *frames[64];
    int n = backtrace(frames, 64);
    if (n > 0) {
        const char hdr[] = "[seagull] stall backtrace:\n";
        if (write(STDERR_FILENO, hdr, sizeof(hdr) - 1u) < 0) {
            /* best-effort diagnostic output */
        }
        backtrace_symbols_fd(frames, n, STDERR_FILENO);
    }
#endif
    atomic_store_explicit(&g_stall_bt_busy, 0u, memory_order_release);
}

static void sg_stall_install_sigusr2(void) {
#if defined(__GLIBC__)
    /* Warm up libgcc unwinder outside signal context to avoid dlopen in handler. */
    void *warmup[4];
    (void)backtrace(warmup, 4);
#endif
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sg_stall_sigusr2_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)sigaction(SIGUSR2, &sa, NULL);
}

static void sg_stall_report(sg_stall_shard_t *s, uint32_t shard_id,
                            uint64_t elapsed_ns, uint32_t active_group,
                            uint32_t active_slot) {
    unsigned long long elapsed_ms = (unsigned long long)(elapsed_ns / 1000000ull);
    fprintf(stderr,
            "[seagull] reactor stall: shard=%u elapsed=%llums group=%u slot=%u\n",
            shard_id, elapsed_ms, active_group, active_slot);
    fflush(stderr);
    if (atomic_load_explicit(&s->registered, memory_order_acquire) != 0u) {
        (void)pthread_kill(s->thread, SIGUSR2);
    }
}

static void *sg_stall_watchdog_main(void *arg) {
    sg_stall_detector_t *det = (sg_stall_detector_t *)arg;

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR2);
    (void)pthread_sigmask(SIG_BLOCK, &mask, NULL);

    struct timespec req;
    req.tv_sec = (time_t)(det->poll_ns / 1000000000ull);
    req.tv_nsec = (long)(det->poll_ns % 1000000000ull);

    while (atomic_load_explicit(&det->stop, memory_order_acquire) == 0u) {
        (void)clock_nanosleep(CLOCK_MONOTONIC, 0, &req, NULL);
        if (atomic_load_explicit(&det->stop, memory_order_acquire) != 0u) {
            break;
        }
        uint64_t now = sg_now_ns();
        if (now == 0) {
            continue;
        }
        for (uint32_t i = 0; i < det->num_shards; i++) {
            sg_stall_shard_t *s = &det->shards[i];
            uint64_t start = atomic_load_explicit(&s->turn_start_ns, memory_order_acquire);
            if (start == 0 || now <= start) {
                continue;
            }
            uint64_t elapsed = now - start;
            if (elapsed < det->threshold_ns) {
                continue;
            }
            uint64_t last = atomic_load_explicit(&s->last_reported_turn, memory_order_relaxed);
            if (last == start) {
                continue;
            }
            atomic_store_explicit(&s->last_reported_turn, start, memory_order_relaxed);
            atomic_fetch_add_explicit(&s->stall_count, 1u, memory_order_relaxed);

            if (det->capture_backtrace) {
                uint32_t grp = atomic_load_explicit(&s->active_group, memory_order_relaxed);
                uint32_t slot = atomic_load_explicit(&s->active_slot, memory_order_relaxed);
                sg_stall_report(s, i, elapsed, grp, slot);
            }
        }
    }
    return NULL;
}

uint64_t sg_stall_create(uint32_t num_shards, uint32_t threshold_ms, bool capture_backtrace) {
    if (num_shards == 0 || threshold_ms == 0) {
        return 0;
    }

    sg_stall_detector_t *det = (sg_stall_detector_t *)calloc(1u, sizeof(*det));
    if (det == NULL) {
        return 0;
    }

    void *raw_shards = NULL;
    size_t shards_bytes = (size_t)num_shards * sizeof(sg_stall_shard_t);
    if (posix_memalign(&raw_shards, 64u, shards_bytes) != 0 || raw_shards == NULL) {
        free(det);
        return 0;
    }
    memset(raw_shards, 0, shards_bytes);

    det->shards = (sg_stall_shard_t *)raw_shards;
    det->num_shards = num_shards;
    det->threshold_ns = (uint64_t)threshold_ms * 1000000ull;

    uint64_t half_ns = det->threshold_ns / 2ull;
    uint64_t max_poll_ns = 10000000ull; /* 10 ms */
    uint64_t min_poll_ns = 500000ull;   /* 0.5 ms */
    det->poll_ns = (half_ns < max_poll_ns) ? half_ns : max_poll_ns;
    if (det->poll_ns < min_poll_ns) {
        det->poll_ns = min_poll_ns;
    }

    det->capture_backtrace = capture_backtrace;
    atomic_init(&det->stop, 0u);

    if (capture_backtrace) {
        (void)pthread_once(&g_stall_sig_once, sg_stall_install_sigusr2);
    }

    if (pthread_create(&det->watchdog, NULL, sg_stall_watchdog_main, det) != 0) {
        free(det->shards);
        free(det);
        return 0;
    }

    return (uint64_t)(uintptr_t)det;
}

void sg_stall_destroy(uint64_t detector) {
    if (detector == 0) {
        return;
    }
    sg_stall_detector_t *det = (sg_stall_detector_t *)(uintptr_t)detector;
    atomic_store_explicit(&det->stop, 1u, memory_order_release);
    (void)pthread_join(det->watchdog, NULL);
    free(det->shards);
    free(det);
}

void sg_stall_register_shard(uint64_t detector, uint32_t shard_id) {
    if (detector == 0) {
        return;
    }
    sg_stall_detector_t *det = (sg_stall_detector_t *)(uintptr_t)detector;
    if (shard_id >= det->num_shards) {
        return;
    }
    sg_stall_shard_t *s = &det->shards[shard_id];
    s->thread = pthread_self();
    atomic_store_explicit(&s->registered, 1u, memory_order_release);
}

void sg_stall_enter_turn(uint64_t detector, uint32_t shard_id, uint64_t now_ns,
                         uint32_t active_group, uint32_t active_slot) {
    if (detector == 0) {
        return;
    }
    sg_stall_detector_t *det = (sg_stall_detector_t *)(uintptr_t)detector;
    if (shard_id >= det->num_shards) {
        return;
    }
    sg_stall_shard_t *s = &det->shards[shard_id];
    atomic_store_explicit(&s->active_group, active_group, memory_order_relaxed);
    atomic_store_explicit(&s->active_slot, active_slot, memory_order_relaxed);
    atomic_store_explicit(&s->turn_start_ns, now_ns, memory_order_release);
}

void sg_stall_leave_turn(uint64_t detector, uint32_t shard_id) {
    if (detector == 0) {
        return;
    }
    sg_stall_detector_t *det = (sg_stall_detector_t *)(uintptr_t)detector;
    if (shard_id >= det->num_shards) {
        return;
    }
    sg_stall_shard_t *s = &det->shards[shard_id];
    atomic_store_explicit(&s->turn_start_ns, 0, memory_order_release);
}

uint32_t sg_stall_count(uint64_t detector, uint32_t shard_id) {
    if (detector == 0) {
        return 0;
    }
    sg_stall_detector_t *det = (sg_stall_detector_t *)(uintptr_t)detector;
    if (shard_id >= det->num_shards) {
        return 0;
    }
    return atomic_load_explicit(&det->shards[shard_id].stall_count, memory_order_relaxed);
}
