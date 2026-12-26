//! Example pure-Cairn Zig application (`hello-zig.elf`) using the Cairn freestanding Zig SDK.

const std = @import("std");
const cairn = @import("cairn");

comptime {
    cairn.entry(main);
}

pub fn main() !void {
    const argc = cairn.env.argc();
    const dom = cairn.domainId();
    _ = cairn.time.nowNs();
    const unix_secs = cairn.time.wallClockUnixSecs();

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

    // Exercise scoped environment overlay and hardware RTC wall clock.
    try cairn.env.set("CAIRN_SDK", "zig");
    var env_buf: [32]u8 = undefined;
    const env_val = try cairn.env.get("CAIRN_SDK", &env_buf);
    if (!std.mem.eql(u8, env_val, "zig")) return cairn.Error.Unknown;
    try cairn.env.remove("CAIRN_SDK");
    if (cairn.env.get("CAIRN_SDK", &env_buf)) |_| {
        return cairn.Error.Unknown;
    } else |_| {}

    // Exercise IPv4 literal resolution (fast-path local parse).
    const lo = try cairn.net.resolve("127.0.0.1");
    if (!std.mem.eql(u8, &lo.octets, &cairn.net.Ipv4Addr.localhost.octets)) {
        return cairn.Error.Unknown;
    }

    try cairn.io.print("  env[CAIRN_SDK] = zig, unix_secs = {d}\n", .{unix_secs});

    // Exercise the demand-zero heap allocator via std.mem.Allocator.
    const alloc = cairn.Allocator.allocator();
    if (alloc.alloc(u8, 64)) |scratch| {
        defer alloc.free(scratch);
        @memset(scratch, 0xA5);
        if (scratch[63] != 0xA5) return cairn.Error.Unknown;
    } else |_| {}

    try cairn.io.flush();
}
