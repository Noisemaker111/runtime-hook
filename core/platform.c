#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "platform.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* Never initial-exec: a library loaded into a running process cannot count on static TLS. */
#ifdef _WIN32
#define RHP_TLS __declspec(thread)
#else
#define RHP_TLS __thread
#endif

static RHP_TLS char rhp_error[512];

void rhp_set_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(rhp_error, sizeof rhp_error, fmt, ap);
    va_end(ap);
}

int64_t rhp_error_text(uint8_t *out, size_t cap) {
    size_t n = strlen(rhp_error);
    if (n > cap) n = cap;
    memcpy(out, rhp_error, n);
    return (int64_t)n;
}

uint64_t rhp_call6(uint64_t fn, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    typedef uint64_t (*fn6)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    return ((fn6)(uintptr_t)fn)(a, b, c, d, e, f);
}

/* Instruction-pointer relocation: a thread stopped at map[2i] resumes at map[2i+1]. */
static uint64_t rhp_remap(uint64_t ip, const uint64_t *map, size_t words) {
    for (size_t i = 0; i + 1 < words; i += 2)
        if (map[i] == ip) return map[i + 1];
    return ip;
}

#ifndef _WIN32
/* ------------------------------------------------------------------ Linux */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define RHP_MAX_THREADS 4096
#define RHP_STOP_SIGNAL (SIGRTMIN + 5)

int32_t rhp_abi(void) { return 0; }
uint32_t rhp_tid(void) { return (uint32_t)syscall(SYS_gettid); }
uint32_t rhp_pid(void) { return (uint32_t)getpid(); }

uint64_t rhp_now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* Fault-safe: the kernel does the copy, so a bad address is an error and not a crash. */
int64_t rhp_mem_read(uint64_t addr, uint8_t *out, size_t n) {
    size_t done = 0;
    while (done < n) {
        uint64_t at = addr + done;
        size_t chunk = RHP_PAGE_BYTES - (size_t)(at & (RHP_PAGE_BYTES - 1));
        if (chunk > n - done) chunk = n - done;
        struct iovec local = {out + done, chunk};
        struct iovec remote = {(void *)(uintptr_t)at, chunk};
        ssize_t got = syscall(SYS_process_vm_readv, getpid(), &local, 1ul, &remote, 1ul, 0ul);
        if (got <= 0) break;
        done += (size_t)got;
    }
    return (done == 0 && n != 0) ? -1 : (int64_t)done;
}

/* Respects page protections: writing read-only memory fails. */
int32_t rhp_mem_write(uint64_t addr, const uint8_t *src, size_t n) {
    struct iovec local = {(void *)src, n};
    struct iovec remote = {(void *)(uintptr_t)addr, n};
    ssize_t put = syscall(SYS_process_vm_writev, getpid(), &local, 1ul, &remote, 1ul, 0ul);
    if (put != (ssize_t)n) {
        rhp_set_error("cannot write %zu bytes at 0x%llx: %s", n, (unsigned long long)addr,
                      put < 0 ? strerror(errno) : "short write");
        return -1;
    }
    return 0;
}

static int64_t rhp_read_file(const char *path, uint8_t *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        rhp_set_error("open %s: %s", path, strerror(errno));
        return -1;
    }
    /* A file that states its size and does not fit is answered without reading it, so the
       caller's second try is the only read. /proc files state 0 and are read through. */
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && (uint64_t)st.st_size > cap) {
        close(fd);
        return (int64_t)st.st_size;
    }
    size_t total = 0;
    char sink[RHP_PAGE_BYTES];
    for (;;) {
        size_t room = total < cap ? cap - total : 0;
        ssize_t got = read(fd, room ? (void *)(out + total) : (void *)sink, room ? room : sizeof sink);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) {
            rhp_set_error("read %s: %s", path, strerror(errno));
            close(fd);
            return -1;
        }
        if (got == 0) break;
        total += (size_t)got;
    }
    close(fd);
    return (int64_t)total; /* may exceed cap: the caller retries with that size */
}

int64_t rhp_memory_map(uint8_t *out, size_t cap) { return rhp_read_file("/proc/self/maps", out, cap); }

int64_t rhp_file(const uint8_t *path, size_t path_len, uint8_t *out, size_t cap) {
    char name[PATH_MAX];
    if (path_len >= sizeof name) {
        rhp_set_error("path too long");
        return -1;
    }
    memcpy(name, path, path_len);
    name[path_len] = 0;
    return rhp_read_file(name, out, cap);
}

int64_t rhp_main_module(uint8_t *out, size_t cap) {
    char path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", path, sizeof path);
    if (n < 0) {
        rhp_set_error("readlink /proc/self/exe: %s", strerror(errno));
        return -1;
    }
    if ((size_t)n <= cap) memcpy(out, path, (size_t)n);
    return (int64_t)n;
}

uint64_t rhp_dlsym(const uint8_t *name, size_t n) {
    char buf[1024];
    if (n >= sizeof buf) return 0;
    memcpy(buf, name, n);
    buf[n] = 0;
    return (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, buf);
}

typedef struct {
    uint64_t start, end;
    int prot;
} rhp_region;

/* Reads /proc/self/maps with raw syscalls into static storage: callable while other threads
   are parked, when malloc's locks may be held by one of them. */
static char rhp_maps_text[1 << 20];

static int rhp_each_region(int (*visit)(rhp_region, void *), void *ctx) {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = 0;
    for (;;) {
        ssize_t got = read(fd, rhp_maps_text + len, sizeof rhp_maps_text - 1 - len);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        len += (size_t)got;
        if (len == sizeof rhp_maps_text - 1) {
            close(fd);
            rhp_set_error("/proc/self/maps is larger than %zu bytes", sizeof rhp_maps_text);
            return -1;
        }
    }
    close(fd);
    rhp_maps_text[len] = 0;
    char *line = rhp_maps_text;
    while (*line) {
        char *p = line;
        rhp_region r = {0, 0, 0};
        r.start = strtoull(p, &p, 16);
        r.end = strtoull(p + 1, &p, 16);
        p++;
        if (p[0] == 'r') r.prot |= PROT_READ;
        if (p[1] == 'w') r.prot |= PROT_WRITE;
        if (p[2] == 'x') r.prot |= PROT_EXEC;
        if (visit(r, ctx)) return 0;
        while (*line && *line != '\n') line++;
        if (*line) line++;
    }
    return 0;
}

typedef struct {
    uint64_t target, previous_end, best, best_distance;
} rhp_gap;

#define RHP_REACH 0x70000000ull

static void rhp_consider(rhp_gap *g, uint64_t lo, uint64_t hi) {
    if (lo < 0x10000) lo = 0x10000;
    if (hi < lo + RHP_PAGE_BYTES) return;
    uint64_t at = g->target & ~(uint64_t)(RHP_PAGE_BYTES - 1);
    if (at < lo) at = lo;
    if (at > hi - RHP_PAGE_BYTES) at = hi - RHP_PAGE_BYTES;
    uint64_t distance = at > g->target ? at - g->target : g->target - at;
    if (distance < g->best_distance) {
        g->best = at;
        g->best_distance = distance;
    }
}

static int rhp_visit_gap(rhp_region r, void *ctx) {
    rhp_gap *g = ctx;
    if (r.start > g->previous_end) rhp_consider(g, g->previous_end, r.start);
    g->previous_end = r.end;
    return 0;
}

/* One RWX page within rel32 reach of target when the address space allows it, anywhere
   otherwise (the patch planner then picks the 14-byte absolute form and says so). */
uint64_t rhp_alloc_near(uint64_t target) {
    for (int attempt = 0; attempt < 8; attempt++) {
        rhp_gap g = {target, 0x10000, 0, RHP_REACH};
        if (rhp_each_region(rhp_visit_gap, &g) != 0) return 0;
        if (!g.best) break;
        void *p = mmap((void *)(uintptr_t)g.best, RHP_PAGE_BYTES, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == (void *)(uintptr_t)g.best) return g.best;
        if (p != MAP_FAILED) munmap(p, RHP_PAGE_BYTES);
    }
    void *p = mmap(NULL, RHP_PAGE_BYTES, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        rhp_set_error("cannot map an executable page: %s", strerror(errno));
        return 0;
    }
    return (uint64_t)(uintptr_t)p;
}

int32_t rhp_code_write(uint64_t addr, const uint8_t *src, size_t n) {
    memcpy((void *)(uintptr_t)addr, src, n);
    return 0;
}

/* Stop the world. Every other thread takes a real-time signal and parks on a futex; on
   release it moves its own instruction pointer out of the bytes that changed. */
static _Atomic uint32_t rhp_stop_generation; /* odd while a stop is in progress */
static _Atomic uint32_t rhp_parked_count, rhp_parked_slots;
static _Atomic uint32_t rhp_left_count;
static uint32_t rhp_parked_tids[RHP_MAX_THREADS];
static uint32_t rhp_signalled[RHP_MAX_THREADS];
#define RHP_MAX_MAP_WORDS 256
static uint64_t rhp_stop_map[RHP_MAX_MAP_WORDS];
static size_t rhp_stop_words;
static int rhp_handler_installed;

static void rhp_futex_wait(_Atomic uint32_t *word, uint32_t seen, const struct timespec *limit) {
    syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, seen, limit, NULL, 0);
}

static void rhp_futex_wake(_Atomic uint32_t *word) {
    syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
}

static void rhp_stop_handler(int sig, siginfo_t *info, void *context) {
    (void)sig;
    (void)info;
    int saved = errno;
    uint32_t generation = atomic_load(&rhp_stop_generation);
    if (generation & 1) {
        /* Named before counted: once the count is full, every name is there to read. */
        uint32_t slot = atomic_fetch_add(&rhp_parked_slots, 1);
        if (slot < RHP_MAX_THREADS) rhp_parked_tids[slot] = (uint32_t)syscall(SYS_gettid);
        atomic_fetch_add(&rhp_parked_count, 1);
        rhp_futex_wake(&rhp_parked_count);
        while (atomic_load(&rhp_stop_generation) == generation) rhp_futex_wait(&rhp_stop_generation, generation, NULL);
        ucontext_t *u = context;
        u->uc_mcontext.gregs[REG_RIP] = (greg_t)rhp_remap((uint64_t)u->uc_mcontext.gregs[REG_RIP], rhp_stop_map, rhp_stop_words);
        atomic_fetch_add(&rhp_left_count, 1);
        rhp_futex_wake(&rhp_left_count);
    }
    errno = saved;
}

static int rhp_contains(const uint32_t *list, uint32_t n, uint32_t tid) {
    for (uint32_t i = 0; i < n; i++)
        if (list[i] == tid) return 1;
    return 0;
}

/* Signals every thread not yet signalled; returns how many were new, -1 on failure. */
static int rhp_signal_new_threads(uint32_t *count) {
    int fd = open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        rhp_set_error("open /proc/self/task: %s", strerror(errno));
        return -1;
    }
    uint32_t self = (uint32_t)syscall(SYS_gettid);
    int added = 0;
    char buf[2048];
    for (;;) {
        long got = syscall(SYS_getdents64, fd, buf, sizeof buf);
        if (got <= 0) break;
        for (long off = 0; off < got;) {
            struct linux_dirent64_local {
                uint64_t ino;
                int64_t off;
                unsigned short reclen;
                unsigned char type;
                char name[];
            } *d = (void *)(buf + off);
            off += d->reclen;
            uint32_t tid = 0;
            for (const char *c = d->name; *c >= '0' && *c <= '9'; c++) tid = tid * 10 + (uint32_t)(*c - '0');
            if (tid == 0 || tid == self || rhp_contains(rhp_signalled, *count, tid)) continue;
            if (*count == RHP_MAX_THREADS) {
                close(fd);
                rhp_set_error("more than %d threads", RHP_MAX_THREADS);
                return -1;
            }
            if (syscall(SYS_tgkill, getpid(), tid, RHP_STOP_SIGNAL) == 0) {
                rhp_signalled[(*count)++] = tid;
                added++;
            }
        }
    }
    close(fd);
    return added;
}

/* For a thread that did not park: it is safe only if it is verifiably outside the patch
   (asleep in a syscall with the signal blocked, or already exiting). */
static int rhp_thread_is_clear(uint32_t tid, uint64_t lo, uint64_t hi) {
    char path[64], text[512];
    snprintf(path, sizeof path, "/proc/self/task/%u/stat", tid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1; /* gone */
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0) return 1;
    text[n] = 0;
    char *state = strrchr(text, ')');
    if (state && (state[2] == 'Z' || state[2] == 'X')) return 1;
    snprintf(path, sizeof path, "/proc/self/task/%u/syscall", tid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0 || text[0] == 'r') return 0; /* "running" */
    text[n] = 0;
    char *last = strrchr(text, ' ');
    if (!last) return 0;
    uint64_t pc = strtoull(last + 1, NULL, 16);
    return pc < lo || pc >= hi;
}

static void rhp_resume_world(void);

static int rhp_stop_world(uint64_t lo, uint64_t hi, const uint64_t *map, size_t words) {
    if (!rhp_handler_installed) {
        struct sigaction action, previous;
        memset(&action, 0, sizeof action);
        action.sa_sigaction = rhp_stop_handler;
        action.sa_flags = SA_SIGINFO | SA_RESTART;
        sigfillset(&action.sa_mask);
        if (sigaction(RHP_STOP_SIGNAL, NULL, &previous) != 0 || previous.sa_handler != SIG_DFL) {
            rhp_set_error("signal %d is already in use by the target", RHP_STOP_SIGNAL);
            return -1;
        }
        if (sigaction(RHP_STOP_SIGNAL, &action, NULL) != 0) {
            rhp_set_error("sigaction: %s", strerror(errno));
            return -1;
        }
        rhp_handler_installed = 1;
    }
    if (words > RHP_MAX_MAP_WORDS) {
        rhp_set_error("relocation map of %zu words is too large", words);
        return -1;
    }
    memcpy(rhp_stop_map, map, words * sizeof *map);
    rhp_stop_words = words;
    memset(rhp_parked_tids, 0, sizeof rhp_parked_tids);
    atomic_store(&rhp_parked_slots, 0);
    atomic_store(&rhp_parked_count, 0);
    atomic_store(&rhp_left_count, 0);
    atomic_fetch_add(&rhp_stop_generation, 1);

    uint32_t signalled = 0;
    /* A loaded machine can leave a thread unscheduled for a long time; this is only waited out then. */
    uint64_t deadline = rhp_now_ns() + 2000000000ull;
    for (;;) {
        int added = rhp_signal_new_threads(&signalled);
        if (added < 0) {
            rhp_resume_world();
            return -1;
        }
        for (;;) {
            uint32_t parked = atomic_load(&rhp_parked_count);
            if (parked >= signalled || rhp_now_ns() >= deadline) break;
            struct timespec step = {0, 5000000};
            rhp_futex_wait(&rhp_parked_count, parked, &step);
        }
        if (added == 0 || rhp_now_ns() >= deadline) break;
    }
    uint32_t parked = atomic_load(&rhp_parked_slots);
    if (parked > RHP_MAX_THREADS) parked = RHP_MAX_THREADS;
    for (uint32_t i = 0; i < signalled; i++) {
        uint32_t tid = rhp_signalled[i];
        if (!rhp_contains(rhp_parked_tids, parked, tid) && !rhp_thread_is_clear(tid, lo, hi)) {
            rhp_set_error("thread %u did not stop and may be inside the bytes to patch", tid);
            rhp_resume_world();
            return -1;
        }
    }
    return 0;
}

static void rhp_resume_world(void) {
    atomic_fetch_add(&rhp_stop_generation, 1);
    rhp_futex_wake(&rhp_stop_generation);
    uint32_t parked = atomic_load(&rhp_parked_count);
    for (;;) {
        uint32_t left = atomic_load(&rhp_left_count);
        if (left >= parked) break;
        rhp_futex_wait(&rhp_left_count, left, NULL);
    }
}

typedef struct {
    uint64_t lo, hi;
    int prot, pages_seen, pages_wanted;
    int prots[4];
} rhp_prot_query;

static int rhp_visit_prot(rhp_region r, void *ctx) {
    rhp_prot_query *q = ctx;
    for (int i = 0; i < q->pages_wanted; i++) {
        uint64_t page = q->lo + (uint64_t)i * RHP_PAGE_BYTES;
        if (page >= r.start && page < r.end) {
            q->prots[i] = r.prot;
            q->pages_seen++;
        }
    }
    return 0;
}

int32_t rhp_patch(uint64_t addr, const uint8_t *src, size_t n, const uint64_t *ip_map, size_t ip_words) {
    uint64_t first = addr & ~(uint64_t)(RHP_PAGE_BYTES - 1);
    uint64_t last = (addr + n - 1) & ~(uint64_t)(RHP_PAGE_BYTES - 1);
    rhp_prot_query q = {first, last, 0, 0, (int)((last - first) / RHP_PAGE_BYTES) + 1, {0}};
    if (n == 0 || q.pages_wanted > 4 || rhp_each_region(rhp_visit_prot, &q) != 0 || q.pages_seen != q.pages_wanted) {
        rhp_set_error("patch range 0x%llx+%zu is not mapped", (unsigned long long)addr, n);
        return -1;
    }
    uint64_t map_lo = addr, map_hi = addr + n;
    if (rhp_stop_world(map_lo, map_hi, ip_map, ip_words) != 0) return -1;
    int result = 0;
    size_t span = (size_t)(last - first) + RHP_PAGE_BYTES;
    if (mprotect((void *)(uintptr_t)first, span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        rhp_set_error("mprotect 0x%llx: %s", (unsigned long long)first, strerror(errno));
        result = -1;
    } else {
        memcpy((void *)(uintptr_t)addr, src, n);
        for (int i = 0; i < q.pages_wanted; i++)
            if (mprotect((void *)(uintptr_t)(first + (uint64_t)i * RHP_PAGE_BYTES), RHP_PAGE_BYTES, q.prots[i]) != 0) {
                rhp_set_error("patched, but restoring page protection failed: %s", strerror(errno));
                result = -2;
            }
    }
    rhp_resume_world();
    return result;
}

#else
/* ------------------------------------------------------------------ Windows */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>

#define RHP_MAX_THREADS 4096
#define RHP_REACH 0x70000000ull

int32_t rhp_abi(void) { return 1; }
uint32_t rhp_tid(void) { return GetCurrentThreadId(); }
uint32_t rhp_pid(void) { return GetCurrentProcessId(); }

uint64_t rhp_now_ns(void) {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    uint64_t q = (uint64_t)c.QuadPart, hz = (uint64_t)f.QuadPart;
    return q / hz * 1000000000ull + q % hz * 1000000000ull / hz;
}

int64_t rhp_mem_read(uint64_t addr, uint8_t *out, size_t n) {
    size_t done = 0;
    while (done < n) {
        uint64_t at = addr + done;
        size_t chunk = RHP_PAGE_BYTES - (size_t)(at & (RHP_PAGE_BYTES - 1));
        if (chunk > n - done) chunk = n - done;
        SIZE_T got = 0;
        if (!ReadProcessMemory(GetCurrentProcess(), (void *)(uintptr_t)at, out + done, chunk, &got) || got == 0) break;
        done += got;
    }
    return (done == 0 && n != 0) ? -1 : (int64_t)done;
}

int32_t rhp_mem_write(uint64_t addr, const uint8_t *src, size_t n) {
    uint64_t at = addr;
    while (at < addr + n) {
        MEMORY_BASIC_INFORMATION m;
        DWORD writable = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if (!VirtualQuery((void *)(uintptr_t)at, &m, sizeof m) || m.State != MEM_COMMIT || !(m.Protect & writable) ||
            (m.Protect & PAGE_GUARD)) {
            rhp_set_error("cannot write %zu bytes at 0x%llx: not writable", n, (unsigned long long)addr);
            return -1;
        }
        at = (uint64_t)(uintptr_t)m.BaseAddress + m.RegionSize;
    }
    SIZE_T put = 0;
    if (!WriteProcessMemory(GetCurrentProcess(), (void *)(uintptr_t)addr, src, n, &put) || put != n) {
        rhp_set_error("WriteProcessMemory at 0x%llx failed: %lu", (unsigned long long)addr, GetLastError());
        return -1;
    }
    return 0;
}

static int rhp_utf8(const wchar_t *wide, char *out, int cap) {
    return WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, cap, NULL, NULL) > 0;
}

/* The same text shape as /proc/self/maps, one line per committed image region, with the
   offset being the RVA, so one Blood parser serves both systems. */
int64_t rhp_memory_map(uint8_t *out, size_t cap) {
    size_t total = 0;
    uint64_t at = 0x10000;
    MEMORY_BASIC_INFORMATION m;
    wchar_t wide[1024];
    char path[2048], line[2200];
    while (VirtualQuery((void *)(uintptr_t)at, &m, sizeof m)) {
        uint64_t start = (uint64_t)(uintptr_t)m.BaseAddress, end = start + m.RegionSize;
        if (m.State == MEM_COMMIT) {
            path[0] = 0;
            if (m.Type == MEM_IMAGE && GetModuleFileNameW((HMODULE)m.AllocationBase, wide, 1024)) {
                if (!rhp_utf8(wide, path, sizeof path)) path[0] = 0;
            }
            DWORD p = m.Protect & 0xff;
            int x = p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
            int w = p == PAGE_READWRITE || p == PAGE_WRITECOPY || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
            int r = p != PAGE_NOACCESS && p != PAGE_EXECUTE;
            int len = snprintf(line, sizeof line, "%llx-%llx %c%c%cp %llx 00:00 0 %s\n", (unsigned long long)start,
                               (unsigned long long)end, r ? 'r' : '-', w ? 'w' : '-', x ? 'x' : '-',
                               (unsigned long long)(start - (uint64_t)(uintptr_t)m.AllocationBase), path);
            if (len > 0) {
                if (total + (size_t)len <= cap) memcpy(out + total, line, (size_t)len);
                total += (size_t)len;
            }
        }
        if (end <= at) break;
        at = end;
    }
    return (int64_t)total;
}

int64_t rhp_file(const uint8_t *path, size_t path_len, uint8_t *out, size_t cap) {
    wchar_t wide[1024];
    int units = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)path, (int)path_len, wide, 1023);
    if (units <= 0) {
        rhp_set_error("bad file path");
        return -1;
    }
    wide[units] = 0;
    HANDLE f = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        rhp_set_error("cannot open file: %lu", GetLastError());
        return -1;
    }
    LARGE_INTEGER size;
    if (!GetFileSizeEx(f, &size)) {
        rhp_set_error("cannot size file: %lu", GetLastError());
        CloseHandle(f);
        return -1;
    }
    if ((uint64_t)size.QuadPart <= cap) {
        size_t done = 0;
        while (done < (size_t)size.QuadPart) {
            size_t left = (size_t)size.QuadPart - done;
            DWORD got = 0;
            if (!ReadFile(f, out + done, left > 0x40000000 ? 0x40000000 : (DWORD)left, &got, NULL) || got == 0) {
                rhp_set_error("cannot read file: %lu", GetLastError());
                CloseHandle(f);
                return -1;
            }
            done += got;
        }
    }
    CloseHandle(f);
    return size.QuadPart;
}

int64_t rhp_main_module(uint8_t *out, size_t cap) {
    wchar_t wide[1024];
    char path[2048];
    if (!GetModuleFileNameW(NULL, wide, 1024) || !rhp_utf8(wide, path, sizeof path)) {
        rhp_set_error("GetModuleFileNameW failed: %lu", GetLastError());
        return -1;
    }
    size_t n = strlen(path);
    if (n <= cap) memcpy(out, path, n);
    return (int64_t)n;
}

uint64_t rhp_dlsym(const uint8_t *name, size_t n) {
    (void)name;
    (void)n;
    return 0; /* PE images have no IFUNC symbols */
}

uint64_t rhp_alloc_near(uint64_t target) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    uint64_t grain = si.dwAllocationGranularity;
    uint64_t base = target & ~(grain - 1);
    for (uint64_t step = grain; step < RHP_REACH; step += grain) {
        for (int side = 0; side < 2; side++) {
            if (side == 0 && base < step) continue;
            uint64_t at = side == 0 ? base - step : base + step;
            MEMORY_BASIC_INFORMATION m;
            if (!VirtualQuery((void *)(uintptr_t)at, &m, sizeof m) || m.State != MEM_FREE) continue;
            void *p = VirtualAlloc((void *)(uintptr_t)at, RHP_PAGE_BYTES, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
            if (p) return (uint64_t)(uintptr_t)p;
        }
    }
    void *p = VirtualAlloc(NULL, RHP_PAGE_BYTES, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!p) rhp_set_error("VirtualAlloc of an executable page failed: %lu", GetLastError());
    return (uint64_t)(uintptr_t)p;
}

int32_t rhp_code_write(uint64_t addr, const uint8_t *src, size_t n) {
    memcpy((void *)(uintptr_t)addr, src, n);
    FlushInstructionCache(GetCurrentProcess(), (void *)(uintptr_t)addr, n);
    return 0;
}

/* MinHook's method: suspend every other thread and move any instruction pointer that sits
   in the changed bytes. Nothing between suspend and resume takes a heap lock. */
static HANDLE rhp_threads[RHP_MAX_THREADS];
static DWORD rhp_thread_ids[RHP_MAX_THREADS];

int32_t rhp_patch(uint64_t addr, const uint8_t *src, size_t n, const uint64_t *ip_map, size_t ip_words) {
    DWORD count = 0, self = GetCurrentThreadId(), pid = GetCurrentProcessId();
    int result = 0, added = 1;
    while (added && result == 0) {
        added = 0;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            rhp_set_error("thread snapshot failed: %lu", GetLastError());
            result = -1;
            break;
        }
        THREADENTRY32 t;
        t.dwSize = sizeof t;
        for (BOOL ok = Thread32First(snap, &t); ok; ok = Thread32Next(snap, &t)) {
            if (t.th32OwnerProcessID != pid || t.th32ThreadID == self) continue;
            DWORD i = 0;
            while (i < count && rhp_thread_ids[i] != t.th32ThreadID) i++;
            if (i < count) continue;
            if (count == RHP_MAX_THREADS) {
                rhp_set_error("more than %d threads", RHP_MAX_THREADS);
                result = -1;
                break;
            }
            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, t.th32ThreadID);
            if (!h) continue; /* exited since the snapshot */
            if (SuspendThread(h) == (DWORD)-1) {
                CloseHandle(h);
                continue;
            }
            rhp_thread_ids[count] = t.th32ThreadID;
            rhp_threads[count++] = h;
            added = 1;
        }
        CloseHandle(snap);
    }
    DWORD old = 0;
    if (result == 0) {
        if (!VirtualProtect((void *)(uintptr_t)addr, n, PAGE_EXECUTE_READWRITE, &old)) {
            rhp_set_error("VirtualProtect 0x%llx failed: %lu", (unsigned long long)addr, GetLastError());
            result = -1;
        } else {
            for (DWORD i = 0; i < count; i++) {
                CONTEXT c;
                c.ContextFlags = CONTEXT_CONTROL;
                if (!GetThreadContext(rhp_threads[i], &c)) {
                    rhp_set_error("cannot read a suspended thread's context: %lu", GetLastError());
                    result = -1;
                    break;
                }
                uint64_t moved = rhp_remap(c.Rip, ip_map, ip_words);
                if (moved != c.Rip) {
                    c.Rip = moved;
                    if (!SetThreadContext(rhp_threads[i], &c)) {
                        rhp_set_error("cannot move a suspended thread: %lu", GetLastError());
                        result = -1;
                        break;
                    }
                }
            }
            if (result == 0) memcpy((void *)(uintptr_t)addr, src, n);
            DWORD ignored;
            if (!VirtualProtect((void *)(uintptr_t)addr, n, old, &ignored)) {
                rhp_set_error("patched, but restoring page protection failed: %lu", GetLastError());
                result = -2;
            }
            FlushInstructionCache(GetCurrentProcess(), (void *)(uintptr_t)addr, n);
        }
    }
    for (DWORD i = 0; i < count; i++) {
        ResumeThread(rhp_threads[i]);
        CloseHandle(rhp_threads[i]);
    }
    return result;
}
#endif
