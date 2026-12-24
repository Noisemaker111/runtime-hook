/* The injected library's native half: the register-saving hook stubs, the lock-free event
   ring, the hook table and the local IPC server. What to capture and how to say it is decided
   in Blood (the rhb_* exports). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#define RH_HIDDEN __attribute__((visibility("hidden"), used))
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#define RH_HIDDEN __attribute__((used))
#endif
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* core/platform.c */
int64_t rhp_mem_read(uint64_t addr, uint8_t *out, size_t n);
uint64_t rhp_now_ns(void);
uint32_t rhp_tid(void);
uint32_t rhp_pid(void);

/* Blood exports; each returns 0 only when it trapped. */
extern int32_t blood_thread_enter(void);
extern const char *blood_last_trap_msg(void);
extern uint64_t rhb_command(uint64_t conn, const uint8_t *line, size_t n);
extern uint64_t rhb_capture(const uint8_t *prog, size_t prog_len, uint32_t phase, uint64_t rsp, uint8_t *entry,
                            size_t entry_len, uint8_t *leave, size_t leave_len, uint8_t *out, size_t cap);
extern uint64_t rhb_format(uint64_t conn, const uint8_t *prog, size_t prog_len, const uint8_t *record, size_t n);

/* ---------------------------------------------------------------- frames and hooks */

/* What the stubs push. Offsets are known to library/capture.blood. */
typedef struct {
    uint8_t ymm[16][32];
    uint64_t gpr[16]; /* encoding order: rax rcx rdx rbx rsp rbp rsi rdi r8..r15 */
    uint64_t rflags;
    uint64_t slot; /* entry: hook id, then the address to continue at */
} rh_frame;

_Static_assert(sizeof(rh_frame) == 656, "frame layout is shared with capture.blood");

#define RH_MAX_HOOKS 4096
#define RH_WANT_LEAVE 1u
#define RH_EMIT_ENTER 2u

typedef struct {
    _Atomic int active;
    uint32_t flags;
    uint64_t target, patch_at, patch_len, trampoline;
    uint64_t limit; /* report only this many calls; 0: all. Later calls are still counted. */
    /* Blobs are never freed: a call already inside the hook may still be reading them. */
    uint8_t *prog, *info, *undo;
    size_t prog_len, info_len, undo_len;
    _Atomic uint64_t calls, events, dropped, filtered, errors;
} rh_hook;

static rh_hook rh_hooks[RH_MAX_HOOKS];
static _Atomic uint32_t rh_next_hook = 1;
static _Atomic uint64_t rh_total_dropped, rh_total_reentrant, rh_total_abandoned;

/* ---------------------------------------------------------------- event ring */

#define RH_SLOT_BYTES 4096
#define RH_SLOTS 4096
#define RH_PHASE_ERROR 255

typedef struct {
    uint32_t hook;
    uint8_t phase, flags;
    uint16_t pad;
    uint32_t tid, len;
    uint64_t call, ts_ns;
} rh_header;

_Static_assert(sizeof(rh_header) == 32, "record header is shared with format.blood");

#define RH_PAYLOAD_MAX (RH_SLOT_BYTES - 8 - sizeof(rh_header))

typedef struct {
    _Atomic uint64_t seq;
    uint8_t data[RH_SLOT_BYTES - 8];
} rh_slot;

static rh_slot *rh_ring;
static _Atomic uint64_t rh_head;
static uint64_t rh_tail;
static _Atomic int rh_consumer_waiting;
static _Atomic uint64_t rh_subscriber;
/* Losses already told to a reader; only the one subscriber's thread touches it. */
static uint64_t rh_reported_dropped;
#ifndef _WIN32
static int rh_wake_fd = -1;
#else
static HANDLE rh_wake_event;
#endif

static void rh_wake(void) {
#ifndef _WIN32
    uint64_t one = 1;
    ssize_t ignored = write(rh_wake_fd, &one, sizeof one); /* a full counter is still awake */
    (void)ignored;
#else
    SetEvent(rh_wake_event);
#endif
}

/* Returns 0 and counts the loss when the ring is full: a hooked game thread never waits. */
static int rh_publish(const rh_header *header, const uint8_t *payload) {
    uint64_t pos = atomic_load_explicit(&rh_head, memory_order_relaxed);
    rh_slot *slot;
    for (;;) {
        slot = &rh_ring[pos % RH_SLOTS];
        uint64_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        int64_t diff = (int64_t)(seq - pos);
        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(&rh_head, &pos, pos + 1, memory_order_relaxed, memory_order_relaxed))
                break;
        } else if (diff < 0) {
            atomic_fetch_add(&rh_total_dropped, 1);
            return 0;
        } else {
            pos = atomic_load_explicit(&rh_head, memory_order_relaxed);
        }
    }
    memcpy(slot->data, header, sizeof *header);
    memcpy(slot->data + sizeof *header, payload, header->len);
    atomic_store_explicit(&slot->seq, pos + 1, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    if (atomic_load_explicit(&rh_consumer_waiting, memory_order_seq_cst)) rh_wake();
    return 1;
}

/* ---------------------------------------------------------------- per-thread state */

#define RH_SHADOW_DEPTH 512

typedef struct {
    uint64_t slot, ret, call;
    uint32_t hook;
    rh_frame entry;
} rh_shadow;

typedef struct {
    uint32_t tid, depth;
    int busy; /* inside the dispatcher: hooked calls made from here pass straight through */
    int own;  /* one of this library's threads: never reported */
    uint8_t scratch[RH_SLOT_BYTES];
    rh_shadow shadow[RH_SHADOW_DEPTH];
} rh_thread;

#ifndef _WIN32
/* Keyed by pthread_self, which is a register read. Thread-local storage is not used: in a
   library loaded into a running process its first touch can call malloc, and malloc may be
   the very function hooked. */
#define RH_THREADS 8192
#define RH_GONE 1
typedef struct {
    _Atomic uintptr_t self;
    rh_thread *state; /* NULL while being built: the thread counts as busy */
} rh_entry;

static rh_entry rh_threads[RH_THREADS];
static pthread_key_t rh_thread_key;

static size_t rh_home(uintptr_t self) { return (size_t)((self >> 6) * 0x9E3779B97F4A7C15ull >> 51); }

static void rh_thread_free(void *p) {
    uintptr_t self = (uintptr_t)pthread_self();
    for (size_t n = 0, i = rh_home(self); n < RH_THREADS; n++, i = (i + 1) % RH_THREADS) {
        uintptr_t key = atomic_load_explicit(&rh_threads[i].self, memory_order_acquire);
        if (key == 0) break;
        if (key == self) {
            rh_threads[i].state = NULL;
            atomic_store_explicit(&rh_threads[i].self, RH_GONE, memory_order_release);
            break;
        }
    }
    munmap(p, sizeof(rh_thread));
}

/* This thread's state, built on first use; NULL means "pass through". */
static rh_thread *rh_state(void) {
    uintptr_t self = (uintptr_t)pthread_self();
    for (size_t n = 0, i = rh_home(self); n < RH_THREADS; n++, i = (i + 1) % RH_THREADS) {
        uintptr_t key = atomic_load_explicit(&rh_threads[i].self, memory_order_acquire);
        if (key == self) return rh_threads[i].state;
        if (key == 0) break;
    }
    for (size_t n = 0, i = rh_home(self); n < RH_THREADS; n++, i = (i + 1) % RH_THREADS) {
        uintptr_t key = atomic_load_explicit(&rh_threads[i].self, memory_order_acquire);
        if (key != 0 && key != RH_GONE) continue;
        if (!atomic_compare_exchange_strong(&rh_threads[i].self, &key, self)) continue;
        void *p = mmap(NULL, sizeof(rh_thread), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            atomic_store_explicit(&rh_threads[i].self, RH_GONE, memory_order_release);
            return NULL;
        }
        ((rh_thread *)p)->tid = rhp_tid();
        ((rh_thread *)p)->busy = 1; /* pthread_setspecific may allocate */
        rh_threads[i].state = p;
        pthread_setspecific(rh_thread_key, p);
        ((rh_thread *)p)->busy = 0;
        return p;
    }
    return NULL;
}
#else
static __declspec(thread) rh_thread *rh_self;
static DWORD rh_thread_key = FLS_OUT_OF_INDEXES;
static void WINAPI rh_thread_free(void *p) {
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

static rh_thread *rh_state(void) {
    if (rh_self) return rh_self;
    rh_thread *p = VirtualAlloc(NULL, sizeof(rh_thread), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    p->tid = rhp_tid();
    p->busy = 1;
    rh_self = p;
    FlsSetValue(rh_thread_key, p);
    p->busy = 0;
    return p;
}
#endif

static void rh_mark_own_thread(void) {
    rh_thread *t = rh_state();
    if (t) t->own = 1;
}

/* ---------------------------------------------------------------- hook dispatch */

void rh_enter_stub(void);
void rh_leave_stub(void);

#define RH_SAVE                                                                                                      \
    "pushfq\n"                                                                                                       \
    "push r15\n push r14\n push r13\n push r12\n push r11\n push r10\n push r9\n push r8\n"                         \
    "push rdi\n push rsi\n push rbp\n push rsp\n push rbx\n push rdx\n push rcx\n push rax\n"                       \
    "sub rsp, 512\n"                                                                                                 \
    "vmovdqu [rsp+0], ymm0\n vmovdqu [rsp+32], ymm1\n vmovdqu [rsp+64], ymm2\n vmovdqu [rsp+96], ymm3\n"            \
    "vmovdqu [rsp+128], ymm4\n vmovdqu [rsp+160], ymm5\n vmovdqu [rsp+192], ymm6\n vmovdqu [rsp+224], ymm7\n"       \
    "vmovdqu [rsp+256], ymm8\n vmovdqu [rsp+288], ymm9\n vmovdqu [rsp+320], ymm10\n vmovdqu [rsp+352], ymm11\n"     \
    "vmovdqu [rsp+384], ymm12\n vmovdqu [rsp+416], ymm13\n vmovdqu [rsp+448], ymm14\n vmovdqu [rsp+480], ymm15\n"   \
    "cld\n"                                                                                                          \
    "mov rbx, rsp\n"                                                                                                 \
    "and rsp, -64\n"                                                                                                 \
    "sub rsp, 32\n"

#define RH_RESTORE \
    "mov rsp, rbx\n" \
    "vmovdqu ymm0, [rsp+0]\n vmovdqu ymm1, [rsp+32]\n vmovdqu ymm2, [rsp+64]\n vmovdqu ymm3, [rsp+96]\n" \
    "vmovdqu ymm4, [rsp+128]\n vmovdqu ymm5, [rsp+160]\n vmovdqu ymm6, [rsp+192]\n vmovdqu ymm7, [rsp+224]\n" \
    "vmovdqu ymm8, [rsp+256]\n vmovdqu ymm9, [rsp+288]\n vmovdqu ymm10, [rsp+320]\n vmovdqu ymm11, [rsp+352]\n" \
    "vmovdqu ymm12, [rsp+384]\n vmovdqu ymm13, [rsp+416]\n vmovdqu ymm14, [rsp+448]\n vmovdqu ymm15, [rsp+480]\n" \
    "add rsp, 512\n" \
    "pop rax\n pop rcx\n pop rdx\n pop rbx\n add rsp, 8\n pop rbp\n pop rsi\n pop rdi\n" \
    "pop r8\n pop r9\n pop r10\n pop r11\n pop r12\n pop r13\n pop r14\n pop r15\n" \
    "popfq\n" \
    "ret\n"

#ifdef _WIN32
#define RH_ARG "mov rcx, rbx\n"
#else
#define RH_ARG "mov rdi, rbx\n"
#endif

/* Entry: the per-hook thunk pushed the hook id, so [rsp] = id and [rsp+8] = return address.
   The dispatcher turns the id slot into the trampoline address and `ret` goes there.
   Leave: reached by the hooked function's own `ret`; one slot is re-made to carry the real
   return address. */
__asm__(".text\n"
        ".intel_syntax noprefix\n"
        ".p2align 4\n"
        ".globl rh_enter_stub\n"
        "rh_enter_stub:\n" RH_SAVE RH_ARG "call rh_dispatch_enter\n" RH_RESTORE
        ".p2align 4\n"
        ".globl rh_leave_stub\n"
        "rh_leave_stub:\n"
        "sub rsp, 8\n" RH_SAVE RH_ARG "call rh_dispatch_leave\n" RH_RESTORE
        ".att_syntax prefix\n");

static void rh_header_init(rh_header *h, uint32_t hook, uint8_t phase, uint32_t tid, uint64_t call, uint32_t len) {
    memset(h, 0, sizeof *h);
    h->hook = hook;
    h->phase = phase;
    h->tid = tid;
    h->call = call;
    h->len = len;
    h->ts_ns = rhp_now_ns();
}

static void rh_emit_error(rh_hook *h, uint32_t id, uint32_t tid, uint64_t call, const char *message) {
    rh_header header;
    size_t n = strlen(message);
    if (n > 512) n = 512;
    rh_header_init(&header, id, RH_PHASE_ERROR, tid, call, (uint32_t)n);
    atomic_fetch_add(&h->errors, 1);
    if (!rh_publish(&header, (const uint8_t *)message)) atomic_fetch_add(&h->dropped, 1);
}

static void rh_emit(rh_hook *h, uint32_t id, uint8_t phase, rh_thread *t, uint64_t call, uint32_t len) {
    rh_header header;
    rh_header_init(&header, id, phase, t->tid, call, len);
    if (rh_publish(&header, t->scratch))
        atomic_fetch_add_explicit(&h->events, 1, memory_order_relaxed);
    else
        atomic_fetch_add(&h->dropped, 1);
}

/* Drops shadow entries whose return slot no longer points at us (longjmp, unwound stacks). */
static void rh_compact(rh_thread *t) {
    uint32_t kept = 0;
    for (uint32_t i = 0; i < t->depth; i++) {
        uint64_t word = 0;
        if (rhp_mem_read(t->shadow[i].slot, (uint8_t *)&word, 8) == 8 && word == (uint64_t)(uintptr_t)rh_leave_stub) {
            if (kept != i) t->shadow[kept] = t->shadow[i];
            kept++;
        } else {
            atomic_fetch_add(&rh_total_abandoned, 1);
        }
    }
    t->depth = kept;
}

RH_HIDDEN void rh_dispatch_enter(rh_frame *f) {
    uint32_t id = (uint32_t)f->slot;
    rh_hook *h = &rh_hooks[id];
    uint64_t *return_slot = (uint64_t *)(f + 1);
    f->slot = h->trampoline;
    f->gpr[4] = (uint64_t)(uintptr_t)return_slot; /* rsp as the function sees it */
#ifndef _WIN32
    int saved = errno;
#else
    DWORD saved = GetLastError();
#endif
    rh_thread *t = rh_state();
    if (t && !t->own && !t->busy) {
        t->busy = 1;
        uint64_t call = atomic_fetch_add_explicit(&h->calls, 1, memory_order_relaxed) + 1;
        uint64_t got = h->limit && call > h->limit ? 1 : rhb_capture(h->prog, h->prog_len, 0, (uint64_t)(uintptr_t)return_slot, (uint8_t *)f, sizeof *f,
                                   NULL, 0, t->scratch, RH_PAYLOAD_MAX);
        if (got == 0) {
            rh_emit_error(h, id, t->tid, call, blood_last_trap_msg());
        } else if (got == 1) {
            if (!h->limit || call <= h->limit)
                atomic_fetch_add_explicit(&h->filtered, 1, memory_order_relaxed);
        } else {
            if (h->flags & RH_EMIT_ENTER) rh_emit(h, id, 0, t, call, (uint32_t)(got - 2));
            if (h->flags & RH_WANT_LEAVE) {
                if (t->depth == RH_SHADOW_DEPTH) rh_compact(t);
                if (t->depth == RH_SHADOW_DEPTH) {
                    rh_emit_error(h, id, t->tid, call, "return not captured: 512 hooked calls already open on this thread");
                } else {
                    rh_shadow *s = &t->shadow[t->depth++];
                    s->slot = (uint64_t)(uintptr_t)return_slot;
                    s->ret = *return_slot;
                    s->call = call;
                    s->hook = id;
                    s->entry = *f;
                    *return_slot = (uint64_t)(uintptr_t)rh_leave_stub;
                }
            }
        }
        t->busy = 0;
    } else if (!t || !t->own) {
        atomic_fetch_add_explicit(&rh_total_reentrant, 1, memory_order_relaxed);
    }
#ifndef _WIN32
    errno = saved;
#else
    SetLastError(saved);
#endif
}

RH_HIDDEN void rh_dispatch_leave(rh_frame *f) {
#ifndef _WIN32
    int saved = errno;
#else
    DWORD saved = GetLastError();
#endif
    uint64_t slot = (uint64_t)(uintptr_t)&f->slot;
    rh_thread *t = rh_state();
    uint32_t i = t ? t->depth : 0;
    while (i > 0 && t->shadow[i - 1].slot != slot) i--;
    if (i == 0) {
        /* Without the saved return address there is nowhere correct to go. */
        fprintf(stderr, "runtime-hook: fatal: hooked function returned on a stack we never saw (fiber switch?)\n");
        abort();
    }
    rh_shadow *s = &t->shadow[i - 1];
    uint32_t id = s->hook;
    rh_hook *h = &rh_hooks[id];
    f->slot = s->ret;
    f->gpr[4] = slot;
    int was_busy = t->busy;
    t->busy = 1;
    uint64_t got = rhb_capture(h->prog, h->prog_len, 1, slot, (uint8_t *)&s->entry, sizeof s->entry, (uint8_t *)f,
                               sizeof *f, t->scratch, RH_PAYLOAD_MAX);
    if (got == 0)
        rh_emit_error(h, id, t->tid, s->call, blood_last_trap_msg());
    else if (got >= 2)
        rh_emit(h, id, 1, t, s->call, (uint32_t)(got - 2));
    t->busy = was_busy;
    memmove(s, s + 1, (size_t)(t->depth - i) * sizeof *s);
    t->depth--;
#ifndef _WIN32
    errno = saved;
#else
    SetLastError(saved);
#endif
}

/* ---------------------------------------------------------------- hook table (from Blood) */

uint64_t rh_enter_address(void) { return (uint64_t)(uintptr_t)rh_enter_stub; }
uint64_t rh_own_address(void) { return (uint64_t)(uintptr_t)rh_dispatch_enter; }
uint64_t rh_hook_limit(void) { return atomic_load(&rh_next_hook); }

uint64_t rh_hook_reserve(void) {
    uint32_t id = atomic_fetch_add(&rh_next_hook, 1);
    if (id >= RH_MAX_HOOKS) {
        atomic_store(&rh_next_hook, RH_MAX_HOOKS);
        return 0;
    }
    return id;
}

static uint8_t *rh_copy(const uint8_t *src, size_t n) {
    uint8_t *p = malloc(n ? n : 1);
    if (p) memcpy(p, src, n);
    return p;
}

/* Before the patch goes in: everything the dispatcher reads. */
int32_t rh_hook_publish(uint64_t id, uint64_t target, uint64_t trampoline, uint32_t flags, uint64_t limit,
                        const uint8_t *prog, size_t prog_len) {
    if (id == 0 || id >= RH_MAX_HOOKS) return -1;
    rh_hook *h = &rh_hooks[id];
    h->target = target;
    h->trampoline = trampoline;
    h->flags = flags;
    h->limit = limit;
    h->prog = rh_copy(prog, prog_len);
    h->prog_len = prog_len;
    return h->prog ? 0 : -1;
}

/* After the patch is in: what listing and removal need. */
int32_t rh_hook_activate(uint64_t id, uint64_t patch_at, uint64_t patch_len, const uint8_t *info, size_t info_len,
                         const uint8_t *undo, size_t undo_len) {
    if (id == 0 || id >= RH_MAX_HOOKS) return -1;
    rh_hook *h = &rh_hooks[id];
    h->patch_at = patch_at;
    h->patch_len = patch_len;
    h->info = rh_copy(info, info_len);
    h->info_len = info_len;
    h->undo = rh_copy(undo, undo_len);
    h->undo_len = undo_len;
    if (!h->info || !h->undo) return -1;
    atomic_store(&h->active, 1);
    return 0;
}

void rh_hook_retire(uint64_t id) {
    if (id > 0 && id < RH_MAX_HOOKS) atomic_store(&rh_hooks[id].active, 0);
}

static int64_t rh_blob(const uint8_t *src, size_t n, uint8_t *out, size_t cap) {
    if (n <= cap) memcpy(out, src, n);
    return (int64_t)n;
}

int64_t rh_hook_info(uint64_t id, uint8_t *out, size_t cap) {
    if (id == 0 || id >= RH_MAX_HOOKS || !atomic_load(&rh_hooks[id].active)) return -1;
    return rh_blob(rh_hooks[id].info, rh_hooks[id].info_len, out, cap);
}

int64_t rh_hook_undo(uint64_t id, uint8_t *out, size_t cap) {
    if (id == 0 || id >= RH_MAX_HOOKS || !atomic_load(&rh_hooks[id].active)) return -1;
    return rh_blob(rh_hooks[id].undo, rh_hooks[id].undo_len, out, cap);
}

/* The active hook whose patched bytes overlap [addr, addr+len), or 0. */
uint64_t rh_hook_overlapping(uint64_t addr, uint64_t len) {
    uint32_t n = atomic_load(&rh_next_hook);
    for (uint32_t id = 1; id < n && id < RH_MAX_HOOKS; id++) {
        rh_hook *h = &rh_hooks[id];
        if (atomic_load(&h->active) && addr < h->patch_at + h->patch_len && h->target < addr + len) return id;
    }
    return 0;
}

uint64_t rh_hook_counter(uint64_t id, uint32_t which) {
    if (id >= RH_MAX_HOOKS) return 0;
    rh_hook *h = &rh_hooks[id];
    switch (which) {
    case 0: return atomic_load(&h->calls);
    case 1: return atomic_load(&h->events);
    case 2: return atomic_load(&h->dropped);
    case 3: return atomic_load(&h->filtered);
    case 4: return atomic_load(&h->errors);
    default: return 0;
    }
}

uint64_t rh_global_counter(uint32_t which) {
    switch (which) {
    case 0: return atomic_load(&rh_total_dropped);
    case 1: return atomic_load(&rh_total_reentrant);
    case 2: return atomic_load(&rh_total_abandoned);
    default: return 0;
    }
}

/* ---------------------------------------------------------------- connections */

typedef struct {
#ifndef _WIN32
    int fd;
#else
    HANDLE pipe, read_done, write_done;
#endif
    int stream, failed;
    int file; /* replies and events go to a file: the startup script has no peer */
    uint32_t owned[16]; /* hooks that live only as long as this connection */
    uint32_t owned_count;
} rh_conn;

#ifndef _WIN32
static int rh_write_all(rh_conn *c, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t put = c->file ? write(c->fd, p, n) : send(c->fd, p, n, MSG_NOSIGNAL);
        if (put < 0 && errno == EINTR) continue;
        if (put <= 0) return -1;
        p += put;
        n -= (size_t)put;
    }
    return 0;
}
#else
static int rh_write_all(rh_conn *c, const uint8_t *p, size_t n) {
    while (n) {
        OVERLAPPED o = {0};
        o.hEvent = c->write_done;
        DWORD put = 0;
        if (!WriteFile(c->pipe, p, (DWORD)n, NULL, &o) && GetLastError() != ERROR_IO_PENDING) return -1;
        if (!GetOverlappedResult(c->pipe, &o, &put, TRUE) || put == 0) return -1;
        p += put;
        n -= put;
    }
    return 0;
}
#endif

int32_t rh_send(uint64_t conn, const uint8_t *p, size_t n) {
    rh_conn *c = (rh_conn *)(uintptr_t)conn;
    if (!c->failed && rh_write_all(c, p, n) != 0) c->failed = 1;
    return c->failed ? -1 : 0;
}

int32_t rh_hook_own(uint64_t conn, uint64_t id) {
    rh_conn *c = (rh_conn *)(uintptr_t)conn;
    if (c->owned_count == sizeof c->owned / sizeof c->owned[0]) return -1;
    c->owned[c->owned_count++] = (uint32_t)id;
    return 0;
}

/* One event stream at a time: two readers would each see only part of it. */
int32_t rh_subscribe(uint64_t conn) {
    uint64_t none = 0;
    if (!atomic_compare_exchange_strong(&rh_subscriber, &none, conn)) return -1;
    ((rh_conn *)(uintptr_t)conn)->stream = 1;
    return 0;
}

static void rh_send_line(rh_conn *c, const char *text) {
    rh_send((uint64_t)(uintptr_t)c, (const uint8_t *)text, strlen(text));
}

/* Trap text is ASCII from the runtime; quotes and controls are replaced, not interpreted. */
static void rh_send_trap(rh_conn *c, const char *what) {
    char line[768], clean[512];
    const char *m = blood_last_trap_msg();
    size_t i = 0;
    for (; m && m[i] && i < sizeof clean - 1; i++) clean[i] = (m[i] < 32 || m[i] == '"' || m[i] == '\\') ? '\'' : m[i];
    clean[i] = 0;
    snprintf(line, sizeof line, "{\"ok\":false,\"error\":\"%s trapped: %s\"}\n", what, clean);
    rh_send_line(c, line);
}

/* Sends every queued record, announcing losses first, however long ago they happened. */
static void rh_drain(rh_conn *c) {
    for (;;) {
        uint64_t dropped = atomic_load(&rh_total_dropped);
        if (dropped != rh_reported_dropped) {
            char line[128];
            snprintf(line, sizeof line, "{\"ev\":\"dropped\",\"count\":%llu}\n",
                     (unsigned long long)(dropped - rh_reported_dropped));
            rh_send_line(c, line);
            if (!c->failed) rh_reported_dropped = dropped;
        }
        rh_slot *slot = &rh_ring[rh_tail % RH_SLOTS];
        if (atomic_load_explicit(&slot->seq, memory_order_acquire) != rh_tail + 1 || c->failed) return;
        rh_header header;
        memcpy(&header, slot->data, sizeof header);
        rh_hook *h = &rh_hooks[header.hook];
        if (rhb_format((uint64_t)(uintptr_t)c, h->prog, h->prog_len, slot->data, sizeof header + header.len) == 0)
            rh_send_trap(c, "event formatting");
        atomic_store_explicit(&slot->seq, rh_tail + RH_SLOTS, memory_order_release);
        rh_tail++;
    }
}

static int rh_ring_has_work(void) {
    return atomic_load_explicit(&rh_ring[rh_tail % RH_SLOTS].seq, memory_order_seq_cst) == rh_tail + 1;
}

#define RH_LINE_MAX (64 * 1024)

#ifndef _WIN32
static pthread_mutex_t rh_command_lock = PTHREAD_MUTEX_INITIALIZER;
#define RH_LOCK() pthread_mutex_lock(&rh_command_lock)
#define RH_UNLOCK() pthread_mutex_unlock(&rh_command_lock)

/* Sleeps until a record is published or the client goes away. */
static void rh_stream(rh_conn *c) {
    while (!c->failed) {
        rh_drain(c);
        atomic_store(&rh_consumer_waiting, 1);
        atomic_thread_fence(memory_order_seq_cst);
        if (!rh_ring_has_work()) {
            struct pollfd fds[2] = {{rh_wake_fd, POLLIN, 0}, {c->fd, POLLIN, 0}};
            if (poll(fds, 2, -1) < 0 && errno != EINTR) c->failed = 1;
            if (fds[1].revents) {
                char byte[64];
                if (recv(c->fd, byte, sizeof byte, MSG_DONTWAIT) <= 0) c->failed = 1;
            }
            if (fds[0].revents & POLLIN) {
                uint64_t count;
                ssize_t ignored = read(rh_wake_fd, &count, sizeof count);
                (void)ignored;
            }
        }
        atomic_store(&rh_consumer_waiting, 0);
    }
}

static int64_t rh_read_some(rh_conn *c, uint8_t *p, size_t cap) {
    for (;;) {
        ssize_t got = recv(c->fd, p, cap, 0);
        if (got < 0 && errno == EINTR) continue;
        return got;
    }
}
#else
static SRWLOCK rh_command_lock = SRWLOCK_INIT;
#define RH_LOCK() AcquireSRWLockExclusive(&rh_command_lock)
#define RH_UNLOCK() ReleaseSRWLockExclusive(&rh_command_lock)

static void rh_stream(rh_conn *c) {
    uint8_t byte[64];
    OVERLAPPED o = {0};
    o.hEvent = c->read_done;
    int reading = 0;
    while (!c->failed) {
        rh_drain(c);
        if (!reading) {
            ResetEvent(c->read_done);
            if (!ReadFile(c->pipe, byte, sizeof byte, NULL, &o) && GetLastError() != ERROR_IO_PENDING) break;
            reading = 1;
        }
        atomic_store(&rh_consumer_waiting, 1);
        atomic_thread_fence(memory_order_seq_cst);
        if (!rh_ring_has_work()) {
            HANDLE waits[2] = {rh_wake_event, c->read_done};
            DWORD woke = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (woke == WAIT_OBJECT_0 + 1) {
                DWORD got = 0;
                reading = 0;
                if (!GetOverlappedResult(c->pipe, &o, &got, FALSE) || got == 0) c->failed = 1;
            } else if (woke != WAIT_OBJECT_0) {
                c->failed = 1;
            }
        }
        atomic_store(&rh_consumer_waiting, 0);
    }
    if (reading) {
        DWORD got;
        CancelIo(c->pipe);
        GetOverlappedResult(c->pipe, &o, &got, TRUE);
    }
}

static int64_t rh_read_some(rh_conn *c, uint8_t *p, size_t cap) {
    OVERLAPPED o = {0};
    o.hEvent = c->read_done;
    ResetEvent(c->read_done);
    DWORD got = 0;
    if (!ReadFile(c->pipe, p, (DWORD)cap, NULL, &o) && GetLastError() != ERROR_IO_PENDING) return -1;
    if (!GetOverlappedResult(c->pipe, &o, &got, TRUE)) return -1;
    return got;
}
#endif

/* A controller that was killed, or whose pipe closed, must not leave its trace behind. */
static void rh_release_owned(rh_conn *c) {
    for (uint32_t i = 0; i < c->owned_count; i++) {
        RH_LOCK();
        if (atomic_load(&rh_hooks[c->owned[i]].active)) {
            char line[64];
            int n = snprintf(line, sizeof line, "{\"cmd\":\"unhook\",\"id\":\"%u\"}", c->owned[i]);
            c->failed = 1; /* nobody left to answer */
            if (!rhb_command((uint64_t)(uintptr_t)c, (const uint8_t *)line, (size_t)n))
                fprintf(stderr, "runtime-hook: removing hook %u trapped: %s\n", c->owned[i], blood_last_trap_msg());
            if (atomic_load(&rh_hooks[c->owned[i]].active))
                fprintf(stderr, "runtime-hook: hook %u could not be removed; `unhook` will say why\n", c->owned[i]);
        }
        RH_UNLOCK();
    }
}

static void rh_serve(rh_conn *c) {
    rh_mark_own_thread();
    uint8_t *buf = malloc(RH_LINE_MAX);
    size_t len = 0;
    if (blood_thread_enter() != 0 || !buf) {
        rh_send_line(c, "{\"ok\":false,\"error\":\"the hook library cannot start a command thread\"}\n");
        free(buf);
        return;
    }
    while (!c->failed && !c->stream) {
        uint8_t *end = memchr(buf, '\n', len);
        if (end) {
            size_t n = (size_t)(end - buf);
            RH_LOCK();
            uint64_t ok = rhb_command((uint64_t)(uintptr_t)c, buf, n);
            if (!ok) rh_send_trap(c, "command");
            RH_UNLOCK();
            memmove(buf, end + 1, len - n - 1);
            len -= n + 1;
            continue;
        }
        if (len == RH_LINE_MAX) {
            rh_send_line(c, "{\"ok\":false,\"error\":\"command line longer than 65536 bytes\"}\n");
            break;
        }
        int64_t got = rh_read_some(c, buf + len, RH_LINE_MAX - len);
        if (got <= 0) break;
        len += (size_t)got;
    }
    if (c->stream) {
        rh_stream(c);
        atomic_store(&rh_subscriber, 0);
    }
    rh_release_owned(c);
    free(buf);
}

/* ---------------------------------------------------------------- server start */

static int rh_ring_init(void) {
#ifndef _WIN32
    void *p = mmap(NULL, sizeof(rh_slot) * RH_SLOTS, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return -1;
#else
    void *p = VirtualAlloc(NULL, sizeof(rh_slot) * RH_SLOTS, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return -1;
#endif
    rh_ring = p;
    for (uint64_t i = 0; i < RH_SLOTS; i++) atomic_store_explicit(&rh_ring[i].seq, i, memory_order_relaxed);
    return 0;
}

#ifndef _WIN32
static char rh_socket_path[108];
static pid_t rh_owner;
static int rh_listener = -1;

static void *rh_conn_thread(void *arg) {
    rh_conn *c = arg;
    rh_serve(c);
    close(c->fd);
    free(c);
    return NULL;
}

/* The library's threads leave the program's signals to the program. */
static int rh_spawn(void *(*fn)(void *), void *arg) {
    sigset_t all, old;
    sigfillset(&all);
    sigdelset(&all, SIGRTMIN + 5); /* the patcher must be able to stop these threads too */
    sigdelset(&all, SIGSEGV);
    sigdelset(&all, SIGBUS);
    sigdelset(&all, SIGABRT);
    pthread_sigmask(SIG_SETMASK, &all, &old);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t thread;
    int rc = pthread_create(&thread, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return rc;
}

static void *rh_accept_thread(void *unused) {
    (void)unused;
    rh_mark_own_thread();
    for (;;) {
        int fd = accept4(rh_listener, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            fprintf(stderr, "runtime-hook: accept failed, no further connections: %s\n", strerror(errno));
            return NULL;
        }
        struct ucred peer;
        socklen_t size = sizeof peer;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || (peer.uid != geteuid() && peer.uid != 0)) {
            fprintf(stderr, "runtime-hook: refused a connection from another user\n");
            close(fd);
            continue;
        }
        rh_conn *c = calloc(1, sizeof *c);
        if (!c) {
            close(fd);
            continue;
        }
        c->fd = fd;
        if (rh_spawn(rh_conn_thread, c) != 0) {
            fprintf(stderr, "runtime-hook: cannot start a connection thread\n");
            close(fd);
            free(c);
        }
    }
}

static const char *rh_listen(void) {
    char dir[64];
    snprintf(dir, sizeof dir, "/tmp/runtime-hook-%u", (unsigned)geteuid());
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) return "cannot create the socket directory";
    struct stat st;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077))
        return "socket directory is not a private directory of ours";
    struct sockaddr_un address;
    memset(&address, 0, sizeof address);
    address.sun_family = AF_UNIX;
    snprintf(rh_socket_path, sizeof rh_socket_path, "%s/%u.sock", dir, (unsigned)getpid());
    snprintf(address.sun_path, sizeof address.sun_path, "%s", rh_socket_path);
    rh_listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (rh_listener < 0) return "socket() failed";
    unlink(rh_socket_path);
    if (bind(rh_listener, (struct sockaddr *)&address, sizeof address) != 0) return "bind() failed";
    if (listen(rh_listener, 16) != 0) return "listen() failed";
    return NULL;
}

static void rh_cleanup(void) {
    if (rh_owner == getpid()) unlink(rh_socket_path); /* a forked child must not remove ours */
}

/* RUNTIME_HOOK_SCRIPT holds one command per line, run before the program's `main`; replies
   and events go to RUNTIME_HOOK_OUT. No controller, so no race with the program's startup. */
static rh_conn rh_script = {.file = 1};
static pthread_mutex_t rh_script_drain = PTHREAD_MUTEX_INITIALIZER;

static void *rh_script_thread(void *unused) {
    (void)unused;
    rh_mark_own_thread();
    if (blood_thread_enter() != 0) return NULL;
    while (!rh_script.failed) {
        pthread_mutex_lock(&rh_script_drain);
        rh_drain(&rh_script);
        pthread_mutex_unlock(&rh_script_drain);
        atomic_store(&rh_consumer_waiting, 1);
        atomic_thread_fence(memory_order_seq_cst);
        if (!rh_ring_has_work()) {
            struct pollfd wake = {rh_wake_fd, POLLIN, 0};
            uint64_t count;
            if (poll(&wake, 1, -1) > 0 && read(rh_wake_fd, &count, sizeof count) < 0 && errno != EAGAIN) break;
        }
        atomic_store(&rh_consumer_waiting, 0);
    }
    return NULL;
}

static void rh_script_command(const char *line, size_t n) {
    RH_LOCK();
    if (!rhb_command((uint64_t)(uintptr_t)&rh_script, (const uint8_t *)line, n)) rh_send_trap(&rh_script, "command");
    RH_UNLOCK();
}

/* At exit: what is still queued, then each hook's counters and where every module sat. */
static void rh_script_finish(void) {
    if (rh_owner != getpid()) return;
    rh_thread *t = rh_state();
    if (t) t->busy = 1;
    if (blood_thread_enter() != 0) return;
    pthread_mutex_lock(&rh_script_drain);
    rh_drain(&rh_script);
    rh_script_command("{\"cmd\":\"list\"}", 14);
    rh_script_command("{\"cmd\":\"modules\"}", 17);
    pthread_mutex_unlock(&rh_script_drain);
}

/* For code already inside the process, such as a JVM agent: one command, its reply in `reply`.
   Returns the reply's length (which may exceed `cap`), or -1. The command takes effect before
   this returns, so a function can be hooked before its first call. */
int64_t rh_command_here(const uint8_t *line, size_t n, uint8_t *reply, size_t cap) {
    if (rh_owner != getpid() || blood_thread_enter() != 0) return -1;
    rh_conn c = {.file = 1, .fd = memfd_create("runtime-hook-reply", MFD_CLOEXEC)};
    if (c.fd < 0) return -1;
    rh_thread *t = rh_state();
    int was_busy = t ? t->busy : 0;
    if (t) t->busy = 1;
    RH_LOCK();
    if (!rhb_command((uint64_t)(uintptr_t)&c, (const uint8_t *)line, n)) rh_send_trap(&c, "command");
    RH_UNLOCK();
    if (t) t->busy = was_busy;
    int64_t len = lseek(c.fd, 0, SEEK_CUR);
    if (len > 0 && cap && pread(c.fd, reply, (size_t)len < cap ? (size_t)len : cap, 0) < 0) len = -1;
    close(c.fd);
    return len;
}

/* RUNTIME_HOOK_PROGRAM names the executable the script is for, so a shell or launcher that
   starts it passes the script on untouched. */
static int rh_script_wanted(void) {
    const char *wanted = getenv("RUNTIME_HOOK_PROGRAM");
    if (!wanted) return 1;
    char path[4096];
    ssize_t n = readlink("/proc/self/exe", path, sizeof path - 1);
    if (n <= 0) return 0;
    path[n] = 0;
    const char *name = strrchr(path, '/');
    return strcmp(name ? name + 1 : path, wanted) == 0;
}

/* A script that cannot run stops the program: running it unhooked would look like silence. */
static void rh_run_script(const char *path) {
    const char *out = getenv("RUNTIME_HOOK_OUT");
    FILE *script = fopen(path, "re");
    rh_script.fd = out ? open(out, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600) : -1;
    if (!script || rh_script.fd < 0 || blood_thread_enter() != 0) {
        fprintf(stderr, "runtime-hook: cannot run RUNTIME_HOOK_SCRIPT=%s into RUNTIME_HOOK_OUT=%s: %s\n", path,
                out ? out : "(unset)", strerror(errno));
        _exit(97);
    }
    uint64_t none = 0;
    atomic_compare_exchange_strong(&rh_subscriber, &none, (uint64_t)(uintptr_t)&rh_script);
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, script)) > 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) n--;
        if (n > 0) rh_script_command(line, (size_t)n);
    }
    free(line);
    fclose(script);
    /* Programs this one starts are not traced, and must not overwrite the output. */
    unsetenv("RUNTIME_HOOK_SCRIPT");
    unsetenv("RUNTIME_HOOK_OUT");
    atexit(rh_script_finish);
    if (rh_spawn(rh_script_thread, NULL) != 0) {
        fprintf(stderr, "runtime-hook: cannot start the event writer\n");
        _exit(97);
    }
}

__attribute__((constructor)) static void rh_start(void) {
    const char *failed = NULL;
    rh_wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (rh_wake_fd < 0 || rh_ring_init() != 0 || pthread_key_create(&rh_thread_key, rh_thread_free) != 0)
        failed = "cannot allocate the event ring";
    if (!failed) failed = rh_listen();
    if (!failed) {
        rh_owner = getpid();
        atexit(rh_cleanup);
        if (rh_spawn(rh_accept_thread, NULL) != 0) failed = "cannot start the server thread";
    }
    const char *script = getenv("RUNTIME_HOOK_SCRIPT");
    if (failed) {
        fprintf(stderr, "runtime-hook: NOT ACTIVE in pid %d: %s (%s)\n", (int)getpid(), failed, strerror(errno));
        if (script) _exit(97);
    } else if (script && rh_script_wanted()) {
        rh_run_script(script);
    }
}

#else

/* The in-process command entry is Linux only; nothing has needed it on Windows. */
int64_t rh_command_here(const uint8_t *line, size_t n, uint8_t *reply, size_t cap) {
    (void)line, (void)n, (void)reply, (void)cap;
    return -1;
}

static DWORD WINAPI rh_conn_thread(void *arg) {
    rh_conn *c = arg;
    rh_serve(c);
    FlushFileBuffers(c->pipe);
    DisconnectNamedPipe(c->pipe);
    CloseHandle(c->pipe);
    CloseHandle(c->read_done);
    CloseHandle(c->write_done);
    free(c);
    return 0;
}

static DWORD WINAPI rh_accept_thread(void *unused) {
    (void)unused;
    rh_mark_own_thread();
    wchar_t name[64];
    swprintf(name, 64, L"\\\\.\\pipe\\runtime-hook-%lu", GetCurrentProcessId());
    /* Owner only: the default named-pipe ACL lets Everyone read. */
    SECURITY_ATTRIBUTES security = {sizeof security, NULL, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1,
                                                              &security.lpSecurityDescriptor, NULL)) {
        fprintf(stderr, "runtime-hook: NOT ACTIVE: cannot build the pipe ACL (%lu)\n", GetLastError());
        return 1;
    }
    DWORD first = FILE_FLAG_FIRST_PIPE_INSTANCE;
    for (;;) {
        HANDLE pipe = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                                       PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES,
                                       65536, 65536, 0, &security);
        if (pipe == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "runtime-hook: NOT ACTIVE: CreateNamedPipe failed (%lu)\n", GetLastError());
            return 1;
        }
        first = 0;
        rh_conn *c = calloc(1, sizeof *c);
        HANDLE connected = CreateEventW(NULL, TRUE, FALSE, NULL);
        OVERLAPPED o = {0};
        o.hEvent = connected;
        DWORD ignored;
        BOOL ok = ConnectNamedPipe(pipe, &o);
        DWORD why = ok ? 0 : GetLastError();
        if (why == ERROR_IO_PENDING) why = GetOverlappedResult(pipe, &o, &ignored, TRUE) ? 0 : GetLastError();
        CloseHandle(connected);
        if (!c || (why != 0 && why != ERROR_PIPE_CONNECTED)) {
            CloseHandle(pipe);
            free(c);
            continue;
        }
        c->pipe = pipe;
        c->read_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        c->write_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE thread = CreateThread(NULL, 0, rh_conn_thread, c, 0, NULL);
        if (thread) CloseHandle(thread);
    }
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        rh_wake_event = CreateEventW(NULL, FALSE, FALSE, NULL);
        rh_thread_key = FlsAlloc(rh_thread_free);
        if (!rh_wake_event || rh_thread_key == FLS_OUT_OF_INDEXES || rh_ring_init() != 0) {
            fprintf(stderr, "runtime-hook: NOT ACTIVE: cannot allocate the event ring\n");
            return FALSE;
        }
        /* Keep the image mapped: hooked code jumps into it. */
        HMODULE pinned;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                           (LPCWSTR)module, &pinned);
        HANDLE thread = CreateThread(NULL, 0, rh_accept_thread, NULL, 0, NULL);
        if (!thread) return FALSE;
        CloseHandle(thread);
    }
    return TRUE;
}
#endif
