/* The controller's OS primitives: the local IPC client and loading the hook library into a
   process that is already running. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

void rhp_set_error(const char *fmt, ...); /* core/platform.c */
uint64_t rhp_now_ns(void);

typedef struct {
#ifndef _WIN32
    int fd;
#else
    HANDLE pipe, done;
    OVERLAPPED pending;
    int reading;
#endif
    uint8_t *data;
    size_t len, cap, line; /* line: length of the line ready to be taken */
} rhc_conn;

static int rhc_room(rhc_conn *c, size_t more) {
    if (c->cap - c->len >= more) return 0;
    size_t cap = c->cap ? c->cap * 2 : 65536;
    while (cap - c->len < more) cap *= 2;
    uint8_t *p = realloc(c->data, cap);
    if (!p) return -1;
    c->data = p;
    c->cap = cap;
    return 0;
}

#ifndef _WIN32
uint64_t rhc_connect(uint32_t pid) {
    struct sockaddr_un address;
    memset(&address, 0, sizeof address);
    address.sun_family = AF_UNIX;
    snprintf(address.sun_path, sizeof address.sun_path, "/tmp/runtime-hook-%u/%u.sock", (unsigned)geteuid(), pid);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        rhp_set_error("socket: %s", strerror(errno));
        return 0;
    }
    if (connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        rhp_set_error("cannot connect to %s: %s (is the hook library loaded in pid %u?)", address.sun_path,
                      strerror(errno), pid);
        close(fd);
        return 0;
    }
    rhc_conn *c = calloc(1, sizeof *c);
    c->fd = fd;
    return (uint64_t)(uintptr_t)c;
}

int32_t rhc_send(uint64_t h, const uint8_t *p, size_t n) {
    rhc_conn *c = (rhc_conn *)(uintptr_t)h;
    while (n) {
        ssize_t put = send(c->fd, p, n, MSG_NOSIGNAL);
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) {
            rhp_set_error("send: %s", strerror(errno));
            return -1;
        }
        p += put;
        n -= (size_t)put;
    }
    return 0;
}

/* 1 when bytes arrived, 0 on timeout, -1 closed or failed. */
static int rhc_fill(rhc_conn *c, int64_t wait_ms) {
    struct pollfd p = {c->fd, POLLIN, 0};
    int ready = poll(&p, 1, wait_ms < 0 ? -1 : wait_ms > 2000000000 ? 2000000000 : (int)wait_ms);
    if (ready < 0 && errno == EINTR) return 1;
    if (ready == 0) return 0;
    if (ready < 0 || rhc_room(c, 65536) != 0) return -1;
    ssize_t got = recv(c->fd, c->data + c->len, c->cap - c->len, 0);
    if (got <= 0) return -1;
    c->len += (size_t)got;
    return 1;
}
#else
uint64_t rhc_connect(uint32_t pid) {
    wchar_t name[64];
    swprintf(name, 64, L"\\\\.\\pipe\\runtime-hook-%u", pid);
    HANDLE pipe;
    for (;;) {
        pipe = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (pipe != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY || !WaitNamedPipeW(name, 2000)) {
            rhp_set_error("cannot open the hook pipe of pid %u: %lu (is the hook library loaded?)", pid, GetLastError());
            return 0;
        }
    }
    rhc_conn *c = calloc(1, sizeof *c);
    c->pipe = pipe;
    c->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    return (uint64_t)(uintptr_t)c;
}

int32_t rhc_send(uint64_t h, const uint8_t *p, size_t n) {
    rhc_conn *c = (rhc_conn *)(uintptr_t)h;
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
    int result = 0;
    while (n && result == 0) {
        OVERLAPPED o = {0};
        o.hEvent = done;
        DWORD put = 0;
        if ((!WriteFile(c->pipe, p, (DWORD)n, NULL, &o) && GetLastError() != ERROR_IO_PENDING) ||
            !GetOverlappedResult(c->pipe, &o, &put, TRUE) || put == 0) {
            rhp_set_error("pipe write failed: %lu", GetLastError());
            result = -1;
        }
        p += put;
        n -= put;
    }
    CloseHandle(done);
    return result;
}

static int rhc_fill(rhc_conn *c, int64_t wait_ms) {
    if (!c->reading) {
        if (rhc_room(c, 65536) != 0) return -1;
        memset(&c->pending, 0, sizeof c->pending);
        c->pending.hEvent = c->done;
        ResetEvent(c->done);
        if (!ReadFile(c->pipe, c->data + c->len, (DWORD)(c->cap - c->len), NULL, &c->pending) &&
            GetLastError() != ERROR_IO_PENDING)
            return -1;
        c->reading = 1;
    }
    DWORD woke = WaitForSingleObject(c->done, wait_ms < 0 ? INFINITE : wait_ms > 2000000000 ? 2000000000 : (DWORD)wait_ms);
    if (woke == WAIT_TIMEOUT) return 0;
    DWORD got = 0;
    c->reading = 0;
    if (woke != WAIT_OBJECT_0 || !GetOverlappedResult(c->pipe, &c->pending, &got, FALSE) || got == 0) return -1;
    c->len += got;
    return 1;
}
#endif

/* Length of the next line (without its newline); -1 timeout, -2 connection closed. A
   negative wait blocks until a line arrives. */
int64_t rhc_next_line(uint64_t h, int64_t wait_ms) {
    rhc_conn *c = (rhc_conn *)(uintptr_t)h;
    uint64_t deadline = wait_ms < 0 ? 0 : rhp_now_ns() + (uint64_t)wait_ms * 1000000ull;
    for (;;) {
        uint8_t *end = c->len ? memchr(c->data, '\n', c->len) : NULL;
        if (end) {
            c->line = (size_t)(end - c->data);
            return (int64_t)c->line;
        }
        int64_t left = -1;
        if (wait_ms >= 0) {
            uint64_t now = rhp_now_ns();
            left = now >= deadline ? 0 : (int64_t)((deadline - now + 999999) / 1000000);
        }
        int got = rhc_fill(c, left);
        if (got < 0) return -2;
        if (got == 0) return -1;
    }
}

void rhc_take_line(uint64_t h, uint8_t *out, size_t cap) {
    rhc_conn *c = (rhc_conn *)(uintptr_t)h;
    memcpy(out, c->data, c->line < cap ? c->line : cap);
    memmove(c->data, c->data + c->line + 1, c->len - c->line - 1);
    c->len -= c->line + 1;
}

void rhc_close(uint64_t h) {
    rhc_conn *c = (rhc_conn *)(uintptr_t)h;
#ifndef _WIN32
    close(c->fd);
#else
    CloseHandle(c->pipe);
    CloseHandle(c->done);
#endif
    free(c->data);
    free(c);
}

/* ---------------------------------------------------------------- injection */

#ifndef _WIN32
/* A thread asleep in one of these holds no allocator or loader lock. */
static int rhc_quiet_syscall(long long nr) {
    static const long long quiet[] = {0 /* read */, 7 /* poll */, 23 /* select */, 34 /* pause */, 35 /* nanosleep */,
                                      43 /* accept */, 45 /* recvfrom */, 47 /* recvmsg */, 61 /* wait4 */,
                                      128 /* rt_sigtimedwait */, 219 /* restart_syscall */, 230 /* clock_nanosleep */,
                                      232 /* epoll_wait */, 270 /* pselect6 */, 271 /* ppoll */, 281 /* epoll_pwait */,
                                      288 /* accept4 */};
    for (size_t i = 0; i < sizeof quiet / sizeof quiet[0]; i++)
        if (quiet[i] == nr) return 1;
    return 0;
}

static void rhc_attach_error(uint32_t pid) {
    int why = errno;
    char scope[8] = "?";
    FILE *f = fopen("/proc/sys/kernel/yama/ptrace_scope", "r");
    if (f) {
        if (fscanf(f, "%7s", scope) != 1) scope[0] = '?';
        fclose(f);
    }
    rhp_set_error("cannot attach to pid %u: %s%s%s%s", pid, strerror(why),
                  why == EPERM ? " (kernel.yama.ptrace_scope=" : "", why == EPERM ? scope : "",
                  why == EPERM ? "; run as root, or start the target with LD_PRELOAD=$(runtime-hook lib))" : "");
}

/* Seizes and stops one thread; 1 when it is usable, 0 when it is busy, -1 on error. */
static int rhc_stop_thread(uint32_t pid, pid_t tid, int any, struct user_regs_struct *regs) {
    if (ptrace(PTRACE_SEIZE, tid, 0, 0) != 0) {
        rhc_attach_error(pid);
        return -1;
    }
    int status;
    if (ptrace(PTRACE_INTERRUPT, tid, 0, 0) != 0 || waitpid(tid, &status, __WALL) != tid || !WIFSTOPPED(status) ||
        ptrace(PTRACE_GETREGS, tid, 0, regs) != 0) {
        rhp_set_error("cannot stop thread %d: %s", (int)tid, strerror(errno));
        ptrace(PTRACE_DETACH, tid, 0, 0);
        return -1;
    }
    if (any || rhc_quiet_syscall((long long)regs->orig_rax)) return 1;
    ptrace(PTRACE_DETACH, tid, 0, 0);
    return 0;
}

/* Calls fn(a, b) on the stopped thread; returning to address 0 faults back to us. */
static int rhc_remote_call(pid_t tid, const struct user_regs_struct *saved, uint64_t sp, uint64_t fn, uint64_t a,
                           uint64_t b, uint64_t *result) {
    struct user_regs_struct r = *saved;
    r.rsp = sp - 8;
    if (ptrace(PTRACE_POKEDATA, tid, (void *)r.rsp, (void *)0) != 0) {
        rhp_set_error("cannot write the target's stack: %s", strerror(errno));
        return -1;
    }
    r.rip = fn;
    r.rdi = a;
    r.rsi = b;
    r.rax = 0;
    r.orig_rax = (unsigned long long)-1;
    if (ptrace(PTRACE_SETREGS, tid, 0, &r) != 0 || ptrace(PTRACE_CONT, tid, 0, 0) != 0) {
        rhp_set_error("cannot run the remote call: %s", strerror(errno));
        return -1;
    }
    for (;;) {
        int status;
        if (waitpid(tid, &status, __WALL) != tid) {
            if (errno == EINTR) continue;
            rhp_set_error("waitpid: %s", strerror(errno));
            return -1;
        }
        if (!WIFSTOPPED(status)) {
            rhp_set_error("the target exited during injection");
            return -1;
        }
        int sig = WSTOPSIG(status);
        if (ptrace(PTRACE_GETREGS, tid, 0, &r) != 0) {
            rhp_set_error("cannot read registers: %s", strerror(errno));
            return -1;
        }
        if (sig == SIGSEGV && r.rip == 0) {
            *result = r.rax;
            return 0;
        }
        if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGABRT) {
            rhp_set_error("the target faulted (signal %d at 0x%llx) while loading the library", sig, r.rip);
            return -1;
        }
        int event = status >> 16;
        if (ptrace(PTRACE_CONT, tid, 0, (void *)(uintptr_t)(event || sig == SIGTRAP ? 0 : sig)) != 0) {
            rhp_set_error("cannot continue the target: %s", strerror(errno));
            return -1;
        }
    }
}

static int rhc_copy(pid_t pid, uint64_t remote, void *local, size_t n, int write) {
    struct iovec l = {local, n}, r = {(void *)(uintptr_t)remote, n};
    ssize_t got = write ? process_vm_writev(pid, &l, 1, &r, 1, 0) : process_vm_readv(pid, &l, 1, &r, 1, 0);
    return got == (ssize_t)n ? 0 : -1;
}

int32_t rhc_inject(uint32_t pid, const uint8_t *path, size_t path_len, uint64_t dlopen_at, uint64_t dlerror_at,
                   int32_t any_thread) {
    char library[4096] = {0};
    if (path_len >= sizeof library) {
        rhp_set_error("library path too long");
        return -1;
    }
    memcpy(library, path, path_len);

    struct user_regs_struct saved;
    pid_t tid = 0;
    int found = rhc_stop_thread(pid, (pid_t)pid, any_thread, &saved);
    if (found < 0) return -1;
    if (found) tid = (pid_t)pid;
    if (!tid) {
        char dir[64];
        snprintf(dir, sizeof dir, "/proc/%u/task", pid);
        DIR *d = opendir(dir);
        if (!d) {
            rhp_set_error("opendir %s: %s", dir, strerror(errno));
            return -1;
        }
        struct dirent *e;
        while (!tid && (e = readdir(d))) {
            pid_t t = (pid_t)atoi(e->d_name);
            if (t <= 0 || t == (pid_t)pid) continue;
            found = rhc_stop_thread(pid, t, 0, &saved);
            if (found > 0) tid = t;
        }
        closedir(d);
    }
    if (!tid) {
        rhp_set_error("no thread of pid %u is asleep in a safe system call; retry, or force with --any-thread", pid);
        return -1;
    }
    uint64_t sp = (saved.rsp - 8192) & ~15ull;
    uint64_t handle = 0;
    int result = -1;
    if (rhc_copy(tid, sp + 64, library, path_len + 1, 1) != 0) {
        rhp_set_error("cannot write the library path into the target: %s", strerror(errno));
    } else if (rhc_remote_call(tid, &saved, sp, dlopen_at, sp + 64, 2 /* RTLD_NOW */, &handle) == 0) {
        if (handle) {
            result = 0;
        } else {
            uint64_t message = 0;
            char text[256] = "no dlerror text";
            if (rhc_remote_call(tid, &saved, sp, dlerror_at, 0, 0, &message) == 0 && message) {
                for (size_t i = 0; i < sizeof text - 1; i++) {
                    if (rhc_copy(tid, message + i, &text[i], 1, 0) != 0) text[i] = 0;
                    if (!text[i]) break;
                }
                text[sizeof text - 1] = 0;
            }
            rhp_set_error("dlopen failed in the target: %s", text);
        }
    }
    if (ptrace(PTRACE_SETREGS, tid, 0, &saved) != 0) {
        rhp_set_error("could not restore the target thread: %s", strerror(errno));
        result = -1;
    }
    ptrace(PTRACE_DETACH, tid, 0, 0);
    return result;
}

int64_t rhc_self_path(uint8_t *out, size_t cap) {
    ssize_t n = readlink("/proc/self/exe", (char *)out, cap);
    return (int64_t)n;
}

int32_t rhc_abi(void) { return 0; }
#else
/* CreateRemoteThread(LoadLibraryW): kernel32 sits at the same address in every process. */
int32_t rhc_inject(uint32_t pid, const uint8_t *path, size_t path_len, uint64_t dlopen_at, uint64_t dlerror_at,
                   int32_t any_thread) {
    (void)dlopen_at;
    (void)dlerror_at;
    (void)any_thread;
    wchar_t wide[1024];
    int units = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)path, (int)path_len, wide, 1023);
    if (units <= 0) {
        rhp_set_error("bad library path");
        return -1;
    }
    wide[units] = 0;
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
                                     PROCESS_VM_WRITE | PROCESS_VM_READ,
                                 FALSE, pid);
    if (!process) {
        rhp_set_error("OpenProcess(%u) failed: %lu", pid, GetLastError());
        return -1;
    }
    int result = -1;
    SIZE_T bytes = (SIZE_T)(units + 1) * sizeof(wchar_t);
    void *remote = VirtualAllocEx(process, NULL, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!remote || !WriteProcessMemory(process, remote, wide, bytes, NULL)) {
        rhp_set_error("cannot write into pid %u: %lu", pid, GetLastError());
    } else {
        LPTHREAD_START_ROUTINE load =
            (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
        HANDLE thread = CreateRemoteThread(process, NULL, 0, load, remote, 0, NULL);
        if (!thread) {
            rhp_set_error("CreateRemoteThread failed: %lu", GetLastError());
        } else {
            DWORD code = 0;
            if (WaitForSingleObject(thread, 15000) != WAIT_OBJECT_0)
                rhp_set_error("LoadLibraryW did not return within 15 s");
            else if (!GetExitCodeThread(thread, &code) || code == 0)
                rhp_set_error("LoadLibraryW failed in the target (missing file or dependency?)");
            else
                result = 0;
            CloseHandle(thread);
        }
    }
    if (remote) VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    CloseHandle(process);
    return result;
}

int64_t rhc_self_path(uint8_t *out, size_t cap) {
    wchar_t wide[1024];
    if (!GetModuleFileNameW(NULL, wide, 1024)) return -1;
    int n = WideCharToMultiByte(CP_UTF8, 0, wide, -1, (char *)out, (int)cap, NULL, NULL);
    return n > 0 ? n - 1 : -1;
}

int32_t rhc_abi(void) { return 1; }
#endif
