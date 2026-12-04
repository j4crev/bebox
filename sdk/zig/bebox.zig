//! Idiomatic Zig Tier 1A WebAssembly SDK for `bebox`.
//!
//! Compile a Zig handler to `wasm32-freestanding`:
//! ```sh
//! zig build-exe -target wasm32-freestanding -O ReleaseSmall -fno-entry \
//!     --export=bebox_alloc --export=bebox_handle handler.zig
//! ```

const std = @import("std");

extern "bebox" fn host_call(
    op_ptr: u32,
    op_len: u32,
    arg_ptr: u32,
    arg_len: u32,
) u64;

var arena_buf: [1024 * 1024]u8 = undefined;
var arena_fba = std.heap.FixedBufferAllocator.init(&arena_buf);

pub fn allocator() std.mem.Allocator {
    return arena_fba.allocator();
}

pub fn resetArena() void {
    arena_fba.reset();
}

pub fn packSlice(bytes: []const u8) u64 {
    const ptr: u32 = @intCast(@intFromPtr(bytes.ptr));
    const len: u32 = @intCast(bytes.len);
    return (@as(u64, ptr) << 32) | @as(u64, len);
}

pub fn unpackSlice(packed_val: u64) []const u8 {
    const ptr: usize = @intCast(packed_val >> 32);
    const len: usize = @intCast(packed_val & 0xFFFF_FFFF);
    if (ptr == 0 or len == 0) return &[_]u8{};
    return @as([*]const u8, @ptrFromInt(ptr))[0..len];
}

/// Invokes a multiplexed `bebox` host capability (`db.*`, `store.query`, `store.exec`,
/// `store.tx.{begin,query,commit,rollback}`, `multi_commit`, `fetch`, `call`, `now_ms`,
/// `rand_u64`, `journal.get`, `journal.put`, `log`).
pub fn hostCall(op: []const u8, arg_json: []const u8) []const u8 {
    const packed_res = host_call(
        @intCast(@intFromPtr(op.ptr)),
        @intCast(op.len),
        @intCast(@intFromPtr(arg_json.ptr)),
        @intCast(arg_json.len),
    );
    return unpackSlice(packed_res);
}

/// Executes a `rodedb` (`[store]`) SQL query; `arg_json` is `{"sql":"...","params":[...]}`.
pub fn storeQuery(arg_json: []const u8) []const u8 {
    return hostCall("store.query", arg_json);
}

/// Executes a `rodedb` (`[store]`) SQL DML statement; `arg_json` is `{"sql":"...","params":[...]}`.
pub fn storeExec(arg_json: []const u8) []const u8 {
    return hostCall("store.exec", arg_json);
}

/// Begins an interactive `rodedb` SSI transaction, returning `{"ok":<tx_id>}`.
pub fn storeTxBegin() []const u8 {
    return hostCall("store.tx.begin", "{}");
}

/// Executes a SQL query/DML inside an open transaction (`{"tx_id":N,"sql":"...","params":[...]}`).
pub fn storeTxQuery(arg_json: []const u8) []const u8 {
    return hostCall("store.tx.query", arg_json);
}

/// Commits an open `rodedb` SSI transaction (`{"tx_id":N}`).
pub fn storeTxCommit(arg_json: []const u8) []const u8 {
    return hostCall("store.tx.commit", arg_json);
}

/// Rolls back an open `rodedb` SSI transaction (`{"tx_id":N}`).
pub fn storeTxRollback(arg_json: []const u8) []const u8 {
    return hostCall("store.tx.rollback", arg_json);
}

/// Single-Cluster Mode atomic multi-engine commit across `[db]` and `[store]`.
pub fn multiCommit(arg_json: []const u8) []const u8 {
    return hostCall("multi_commit", arg_json);
}

/// Exported allocator required by `bebox-runtime`'s Tier 1A Wasm ABI.
pub export fn bebox_alloc(len: u32) u32 {
    const n = if (len == 0) 1 else len;
    const slice = allocator().alloc(u8, n) catch return 0;
    return @intCast(@intFromPtr(slice.ptr));
}

/// Resets the per-request bump arena after the host finishes reading the response.
pub export fn bebox_reset() void {
    resetArena();
}
