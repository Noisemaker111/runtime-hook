/* A small "game" to hook: structs, matrix math, packets, floats, stack arguments, threads and
   awkward prologues. Commands on stdin; what the program itself saw goes to stdout, so a test
   compares the hook's account with the target's. Builds on Linux and Windows. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define API __declspec(dllexport) __declspec(noinline)
#define DATA __declspec(dllexport)
typedef HANDLE thread_t;
#define THREAD_RESULT DWORD WINAPI
static void thread_start(thread_t *t, DWORD(WINAPI *fn)(void *), void *arg) { *t = CreateThread(NULL, 0, fn, arg, 0, NULL); }
static void thread_join(thread_t t) { WaitForSingleObject(t, INFINITE); CloseHandle(t); }
static uint64_t now_ns(void) {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (uint64_t)((double)c.QuadPart * 1e9 / (double)f.QuadPart);
}
#else
#include <pthread.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>
#define API __attribute__((noinline, visibility("default")))
#define DATA
typedef pthread_t thread_t;
#define THREAD_RESULT void *
static void thread_start(thread_t *t, void *(*fn)(void *), void *arg) { pthread_create(t, NULL, fn, arg); }
static void thread_join(thread_t t) { pthread_join(t, NULL); }
static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
#endif

typedef struct { float x, y, z; } Vec3;
typedef struct { float m[16]; } Mat4;
typedef struct { uint32_t id; float hp; Vec3 pos; char name[24]; } Player;
typedef struct { uint32_t socket; uint32_t sent_packets; uint64_t sent_bytes; char peer[32]; } Conn;
typedef struct { uint32_t count; Player *active; Player players[4]; } World;

DATA World g_world;
DATA Player *g_player_ptr;
DATA Conn g_conn;
DATA volatile uint64_t g_sequence;
static volatile int g_sink;

API float damage_player(Player *p, float amount) {
    p->hp -= amount;
    if (p->hp < 0) p->hp = 0;
    return p->hp;
}

API float transform_point(const Mat4 *m, const Vec3 *in, Vec3 *out) {
    out->x = m->m[0] * in->x + m->m[1] * in->y + m->m[2] * in->z + m->m[3];
    out->y = m->m[4] * in->x + m->m[5] * in->y + m->m[6] * in->z + m->m[7];
    out->z = m->m[8] * in->x + m->m[9] * in->y + m->m[10] * in->z + m->m[11];
    return out->x + out->y + out->z;
}

API void mat4_mul(Mat4 *out, const Mat4 *a, const Mat4 *b) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++) {
            float s = 0;
            for (int k = 0; k < 4; k++) s += a->m[r * 4 + k] * b->m[k * 4 + c];
            out->m[r * 4 + c] = s;
        }
}

API uint32_t packet_checksum(const uint8_t *data, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) h = (h ^ data[i]) * 16777619u;
    return h;
}

API int packet_send(Conn *c, const uint8_t *data, uint32_t len) {
    c->sent_packets++;
    c->sent_bytes += len;
    g_sink = (int)packet_checksum(data, len);
    return (int)len;
}

API int64_t sum10(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) {
    return (int64_t)a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i + 10 * j;
}

API uint64_t next_sequence(void) { return ++g_sequence; }

API int clamp_health(int v) {
    if (v > 100) return 100;
    if (v < 0) return 0;
    return v;
}

API uint64_t fib(uint32_t n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

API int tail_inner(int x) { return x * 7 + g_sink * 0; }
API int tail_outer(int x) { return tail_inner(x + 1); }

API uint64_t hammer(uint64_t x) { return x * 2654435761u + 17; }

API uint64_t bench_target(uint64_t a, uint64_t b) { return a * 31 + b; }

#ifndef _WIN32
/* Three bytes of code with the next function right behind: no room for any patch. */
int too_short(void);
__asm__(".text\n .p2align 4\n .globl too_short\n .type too_short, @function\n"
        "too_short:\n xor %eax, %eax\n ret\n .size too_short, .-too_short\n"
        ".type too_short_neighbour, @function\n too_short_neighbour:\n push %rbp\n pop %rbp\n ret\n");
#endif

/* Calls cross a volatile pointer, as calls between a game's modules do: otherwise the compiler
   reuses what it knows of a callee and never looks at the value a hook rewrote. */
static float (*volatile v_damage)(Player *, float) = damage_player;
static float (*volatile v_transform)(const Mat4 *, const Vec3 *, Vec3 *) = transform_point;
static void (*volatile v_mul)(Mat4 *, const Mat4 *, const Mat4 *) = mat4_mul;
static int (*volatile v_send)(Conn *, const uint8_t *, uint32_t) = packet_send;
static int64_t (*volatile v_sum10)(int, int, int, int, int, int, int, int, int, int) = sum10;
static uint64_t (*volatile v_sequence)(void) = next_sequence;
static int (*volatile v_clamp)(int) = clamp_health;
static uint64_t (*volatile v_fib)(uint32_t) = fib;
static int (*volatile v_tail)(int) = tail_outer;
static uint64_t (*volatile v_bench)(uint64_t, uint64_t) = bench_target;
static uint64_t (*volatile v_hammer)(uint64_t) = hammer;
static uint32_t (*volatile v_checksum)(const uint8_t *, size_t) = packet_checksum;

static void reset_world(void) {
    memset(&g_world, 0, sizeof g_world);
    g_world.count = 2;
    g_world.players[0] = (Player){7, 100.0f, {1.5f, 2.0f, -3.25f}, "Rexxar"};
    g_world.players[1] = (Player){42, 55.5f, {10.0f, 20.0f, 30.0f}, "Blue \"Raptor\""};
    g_world.active = &g_world.players[0];
    g_player_ptr = &g_world.players[1];
    g_conn = (Conn){9, 0, 0, "10.0.0.2:7777"};
}

static void tick(void) {
    static const uint8_t packet[] = {0x01, 0x02, 0xfe, 0xff, 'h', 'e', 'l', 'l', 'o', 0};
    Mat4 m = {{1, 0, 0, 10, 0, 2, 0, 20, 0, 0, 3, 30, 0, 0, 0, 1}};
    Mat4 product;
    Vec3 out = {0, 0, 0};
    Player *p = g_world.active;
    p->hp = 100.0f;
    float hp = v_damage(p, 12.5f);
    float total = v_transform(&m, &p->pos, &out);
    v_mul(&product, &m, &m);
    int sent = v_send(&g_conn, packet, sizeof packet);
    int64_t sum = v_sum10(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    uint64_t seq = v_sequence();
    int clamped = v_clamp(250);
    uint64_t f = v_fib(6);
    int tail = v_tail(5);
    uint32_t crc = v_checksum(packet, sizeof packet);
    printf("tick crc=%08x hp=%.2f player_hp=%.2f total=%.2f out=%.2f,%.2f,%.2f m03=%.2f sent=%d sum=%lld seq=%llu clamp=%d fib=%llu tail=%d\n",
           crc, hp, p->hp, total, out.x, out.y, out.z, product.m[3], sent, (long long)sum, (unsigned long long)seq, clamped,
           (unsigned long long)f, tail);
}

/* Best and median of many short batches: a batch that was preempted on a busy machine drops
   out of the best figure instead of inflating it. */
static int by_time(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static void bench(uint64_t calls) {
    enum { BATCH = 1000 };
    static uint64_t times[10000];
    uint64_t batches = calls / BATCH, acc = 0;
    if (batches == 0 || batches > 10000) batches = 10000;
    for (uint64_t r = 0; r < batches; r++) {
        uint64_t start = now_ns();
        for (uint64_t i = 0; i < BATCH; i++) acc = v_bench(acc, i);
        times[r] = now_ns() - start;
    }
    qsort(times, batches, sizeof times[0], by_time);
    printf("bench calls=%llu best_ns=%.1f median_ns=%.1f check=%llu\n", (unsigned long long)(batches * BATCH),
           (double)times[0] / BATCH, (double)times[batches / 2] / BATCH, (unsigned long long)acc);
}

static volatile int g_stop;
typedef struct { uint64_t calls, wrong; } Tally;

static THREAD_RESULT hammer_thread(void *arg) {
    Tally *t = arg;
    for (uint64_t i = 0; !g_stop; i++) {
        if (v_hammer(i) != i * 2654435761u + 17) t->wrong++;
        t->calls++;
    }
    return 0;
}

static THREAD_RESULT sleeper_thread(void *arg) {
    (void)arg;
    for (;;) {
#ifdef _WIN32
        Sleep(5);
#else
        usleep(5000);
#endif
        if (g_stop == 2) return 0;
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    reset_world();
#ifndef _WIN32
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], "--allow-ptrace") == 0) prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    printf("ready pid=%d\n", (int)getpid());
#else
    (void)argc;
    (void)argv;
    printf("ready pid=%lu\n", GetCurrentProcessId());
#endif
    thread_t idle, workers[4];
    Tally tallies[4];
    int hammering = 0;
    thread_start(&idle, sleeper_thread, NULL);
    char line[128];
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\r\n")] = 0;
        if (strcmp(line, "tick") == 0) {
            tick();
        } else if (strncmp(line, "bench ", 6) == 0) {
            bench(strtoull(line + 6, NULL, 10));
        } else if (strcmp(line, "hammer") == 0 && !hammering) {
            g_stop = 0;
            memset(tallies, 0, sizeof tallies);
            for (int i = 0; i < 4; i++) thread_start(&workers[i], hammer_thread, &tallies[i]);
            hammering = 1;
            printf("hammering\n");
        } else if (strcmp(line, "calm") == 0 && hammering) {
            g_stop = 1;
            uint64_t calls = 0, wrong = 0;
            for (int i = 0; i < 4; i++) {
                thread_join(workers[i]);
                calls += tallies[i].calls;
                wrong += tallies[i].wrong;
            }
            hammering = 0;
            printf("calm calls=%llu wrong=%llu\n", (unsigned long long)calls, (unsigned long long)wrong);
        } else if (strncmp(line, "alloc ", 6) == 0) {
            /* libc's malloc, as a hooked library function. */
            void *volatile block = malloc(strtoull(line + 6, NULL, 10));
            printf("alloc ok=%d\n", block != NULL);
            free(block);
        } else if (strcmp(line, "quit") == 0) {
            break;
        } else {
            printf("unknown %s\n", line);
        }
    }
    g_stop = 2;
    thread_join(idle);
    return 0;
}
