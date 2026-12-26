//! Example pure-Cairn Zig application using the Cairn freestanding Zig SDK.

const cairn = @import("cairn");

comptime {
    cairn.entry(main);
}

pub fn main() !void {
    try cairn.io.print("Hello from Cairn Zig SDK (domain {d}, t={d} ns)\n", .{
        cairn.domainId(),
        cairn.time.nowNs(),
    });

    const argc = cairn.env.argc();
    var arg_buf: [256]u8 = undefined;
    var i: usize = 0;
    while (i < argc) : (i += 1) {
        const arg = try cairn.env.arg(i, &arg_buf);
        try cairn.io.print("  argv[{d}] = {s}\n", .{ i, arg });
    }

    // Exercise the demand-zero heap allocator via std.mem.Allocator.
    const alloc = cairn.Allocator.allocator();
    const scratch = try alloc.alloc(u8, 64);
    defer alloc.free(scratch);
    @memset(scratch, 0xA5);

    try cairn.io.flush();
}
