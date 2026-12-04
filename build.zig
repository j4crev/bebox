const std = @import("std");

pub fn build(b: *std.Build) void {
    // Export the `bebox` module so downstream Zig projects can consume it via
    // `zig fetch --save` and `b.dependency("bebox", .{}).module("bebox")`.
    _ = b.addModule("bebox", .{
        .root_source_file = b.path("sdk/zig/bebox.zig"),
    });
}
