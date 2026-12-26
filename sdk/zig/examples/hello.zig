//! Example pure-Cairn Zig application (`hello-zig.elf`) using the Cairn freestanding Zig SDK.

const cairn = @import("cairn");

comptime {
    cairn.entry(main);
}

pub fn main() !void {
    const argc = cairn.env.argc();
    const dom = cairn.domainId();
    _ = cairn.time.nowNs();

    try cairn.io.print("hello from Cairn Zig SDK (argc={d}, domain={d})\n", .{
        argc,
        dom,
    });

    var arg_buf: [256]u8 = undefined;
    var i: usize = 0;
    while (i < argc) : (i += 1) {
        const arg = try cairn.env.arg(i, &arg_buf);
        try cairn.io.print("  argv[{d}] = {s}\n", .{ i, arg });
    }

    // Exercise the demand-zero heap allocator via std.mem.Allocator.
    const alloc = cairn.Allocator.allocator();
    if (alloc.alloc(u8, 64)) |scratch| {
        defer alloc.free(scratch);
        @memset(scratch, 0xA5);
        if (scratch[63] != 0xA5) return cairn.Error.Unknown;
    } else |_| {}

    try cairn.io.flush();
}
