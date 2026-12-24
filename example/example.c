/* The native edge of the example: run the Blood installer at load, keep the trampoline. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern uint64_t rhx_install(void);
extern const char *blood_last_trap_msg(void);

static uint64_t original;

void rhx_set_original(uint64_t addr) { original = addr; }
uint64_t rhx_original(void) { return original; }
void rhx_complain(const uint8_t *why, size_t n) { fprintf(stderr, "detour example: %.*s\n", (int)n, (const char *)why); }

__attribute__((constructor)) static void start(void) {
    uint64_t done = rhx_install();
    if (done == 0) fprintf(stderr, "detour example: installer trapped: %s\n", blood_last_trap_msg());
    if (done != 1) abort(); /* a hook library that did not hook must not look loaded */
}
