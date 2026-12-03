/*
 * bebox.h — Single-header C / C++ Tier 1A WebAssembly SDK for `bebox`.
 *
 * Compile with Clang / WASI-SDK:
 *   clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry \
 *         -Wl,--export=bebox_alloc -Wl,--export=bebox_handle \
 *         -Wl,--allow-undefined -o handler.wasm handler.c
 *
 * Or with WASI libc (`-Wl,--export=bebox_alloc -Wl,--export=bebox_handle`).
 */
#ifndef BEBOX_H
#define BEBOX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Import `bebox::host_call(op_ptr, op_len, arg_ptr, arg_len) -> u64 (ptr<<32 | len)` */
__attribute__((import_module("bebox"), import_name("host_call")))
extern uint64_t bebox_host_call_raw(
    uint32_t op_ptr,
    uint32_t op_len,
    uint32_t arg_ptr,
    uint32_t arg_len
);

static inline uint64_t bebox_pack(const void *ptr, uint32_t len) {
    return (((uint64_t)(uintptr_t)ptr) << 32) | (uint64_t)len;
}

static inline uint32_t bebox_unpack_ptr(uint64_t packed) {
    return (uint32_t)(packed >> 32);
}

static inline uint32_t bebox_unpack_len(uint64_t packed) {
    return (uint32_t)(packed & 0xFFFFFFFFu);
}

/* Simple bump allocator for `-nostdlib` Wasm builds (define BEBOX_USE_MALLOC to use libc malloc). */
#ifndef BEBOX_USE_MALLOC
#ifndef BEBOX_ARENA_BYTES
#define BEBOX_ARENA_BYTES (1024u * 1024u)
#endif
static uint8_t bebox_arena[BEBOX_ARENA_BYTES];
static uint32_t bebox_arena_off = 0;

__attribute__((export_name("bebox_alloc")))
uint32_t bebox_alloc(uint32_t len) {
    uint32_t aligned = (bebox_arena_off + 7u) & ~7u;
    if (aligned + len > BEBOX_ARENA_BYTES) {
        return 0;
    }
    bebox_arena_off = aligned + len;
    return (uint32_t)(uintptr_t)&bebox_arena[aligned];
}

__attribute__((export_name("bebox_reset")))
void bebox_reset(void) {
    bebox_arena_off = 0;
}
#else
#include <stdlib.h>
__attribute__((export_name("bebox_alloc")))
uint32_t bebox_alloc(uint32_t len) {
    void *p = malloc(len ? len : 1);
    return (uint32_t)(uintptr_t)p;
}
#endif

typedef struct {
    const char *ptr;
    uint32_t len;
} bebox_slice_t;

/* Invoke any multiplexed `bebox` capability (`db.get`, `db.call`, `fetch`, `now_ms`, etc.). */
static inline bebox_slice_t bebox_host_call(
    const char *op,
    uint32_t op_len,
    const char *arg_json,
    uint32_t arg_len
) {
    uint64_t packed = bebox_host_call_raw(
        (uint32_t)(uintptr_t)op,
        op_len,
        (uint32_t)(uintptr_t)arg_json,
        arg_len
    );
    bebox_slice_t s;
    s.ptr = (const char *)(uintptr_t)bebox_unpack_ptr(packed);
    s.len = bebox_unpack_len(packed);
    return s;
}

#ifdef __cplusplus
}
#endif

#endif /* BEBOX_H */
