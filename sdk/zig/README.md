# bebox Zig SDK

Idiomatic Zig Tier 1A WebAssembly (`wasm32-freestanding`) SDK for `bebox` handlers.

## Install via Zig package manager

```sh
zig fetch --save https://github.com/j4crev/bebox/archive/refs/tags/v0.1.0.tar.gz
```

Then wire the `bebox` module into your `wasm32-freestanding` executable in `build.zig`:

```zig
const bebox_dep = b.dependency("bebox", .{});
exe.root_module.addImport("bebox", bebox_dep.module("bebox"));
```

## Example

```zig
const bebox = @import("bebox");

comptime {
    _ = bebox.bebox_alloc;
    _ = bebox.bebox_reset;
}

pub export fn bebox_handle(h_ptr: u32, h_len: u32, r_ptr: u32, r_len: u32) u64 {
    _ = h_ptr;
    _ = h_len;
    _ = r_ptr;
    _ = r_len;
    const res = bebox.storeQuery("{\"sql\":\"SELECT 1\",\"params\":[]}");
    return bebox.packSlice(res);
}
```
