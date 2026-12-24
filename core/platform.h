/* OS primitives behind the Blood hooking core. Every failure returns an error the
   caller must handle; rhp_error_text() says why. */
#ifndef RHP_PLATFORM_H
#define RHP_PLATFORM_H
#include <stddef.h>
#include <stdint.h>

#define RHP_PAGE_BYTES 4096

int32_t rhp_abi(void); /* 0 = System V x86-64, 1 = Windows x64 */
int64_t rhp_mem_read(uint64_t addr, uint8_t *out, size_t n);
int32_t rhp_mem_write(uint64_t addr, const uint8_t *src, size_t n);
uint64_t rhp_alloc_near(uint64_t target);
int32_t rhp_code_write(uint64_t addr, const uint8_t *src, size_t n);
int32_t rhp_patch(uint64_t addr, const uint8_t *src, size_t n, const uint64_t *ip_map, size_t ip_words);
int64_t rhp_memory_map(uint8_t *out, size_t cap);
/* Returns the file's size; the bytes are complete only when it is <= cap. */
int64_t rhp_file(const uint8_t *path, size_t path_len, uint8_t *out, size_t cap);
int64_t rhp_main_module(uint8_t *out, size_t cap);
uint64_t rhp_dlsym(const uint8_t *name, size_t n);
int64_t rhp_error_text(uint8_t *out, size_t cap);
void rhp_set_error(const char *fmt, ...);
uint64_t rhp_now_ns(void);
uint32_t rhp_tid(void);
uint32_t rhp_pid(void);

/* Call an integer-argument function through its address: Blood 0.0.19 library exports
   cannot make indirect calls, so a detour written in Blood reaches its original here. */
uint64_t rhp_call6(uint64_t fn, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f);

#endif
