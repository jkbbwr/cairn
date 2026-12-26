//! Cairn OS Native Freestanding Zig SDK.
//!
//! Wraps the pure-Cairn C ABI (`crates/cairn-sys`, `include/cairn.h`,
//! `include/cairn_app.h`) and single-trap `ring_enter` inline assembly across
//! `aarch64`, `x86_64`, and `riscv64` into idiomatic freestanding Zig.

const std = @import("std");
const builtin = @import("builtin");

/// Default demand-zero heap reservation requested by `cairn.entry` (8 MiB).
pub const default_heap_bytes: usize = 8 * 1024 * 1024;

/// Sentinel invalid capability slot (`CAIRN_CAP_INVALID`).
pub const cap_invalid: u32 = 0xFFFF_FFFF;

/// Single-trap `ring_enter` flags (`CAIRN_ENTER_*`).
pub const enter_flags = struct {
    pub const submit: u64 = 1 << 0;
    pub const wait: u64 = 1 << 1;
    pub const park_wait: u64 = 1 << 2;
    pub const yield: u64 = 1 << 3;
};

/// Cairn negative error codes mapped directly into a Zig error set.
pub const Error = error{
    InvalidArgument,
    PermissionDenied,
    BadCapability,
    Revoked,
    OutOfMemory,
    QuotaExceeded,
    WouldBlock,
    Busy,
    Deadlock,
    GrantExpired,
    DuplicateSlot,
    TimedOut,
    Overflow,
    Unsupported,
    Unknown,
};

/// Converts a negative Cairn ABI error code (`CAIRN_ERR_*`) into `cairn.Error`.
pub fn errorFromCode(code: i64) Error {
    return switch (code) {
        -1 => Error.InvalidArgument,
        -2 => Error.PermissionDenied,
        -3 => Error.BadCapability,
        -4 => Error.Revoked,
        -5 => Error.OutOfMemory,
        -6 => Error.QuotaExceeded,
        -7 => Error.WouldBlock,
        -8 => Error.Busy,
        -9 => Error.Deadlock,
        -10 => Error.GrantExpired,
        -11 => Error.DuplicateSlot,
        -12 => Error.TimedOut,
        -13 => Error.Overflow,
        -14 => Error.Unsupported,
        else => Error.Unknown,
    };
}

inline fn checkVoid(rc: i64) Error!void {
    if (rc < 0) return errorFromCode(rc);
}

inline fn checkSize(rc: i64) Error!usize {
    if (rc < 0) return errorFromCode(rc);
    return @intCast(rc);
}

/// Raw `extern "C"` symbols exported by `crates/cairn-sys`.
pub const abi = struct {
    pub extern fn cairn_ring_enter(flags: u64, min_complete: u64, deadline_ns: u64) callconv(.c) i64;
    pub extern fn cairn_yield() callconv(.c) i64;
    pub extern fn cairn_abi_version() callconv(.c) u32;
    pub extern fn cairn_domain_id() callconv(.c) u32;

    pub extern fn cairn_app_init(boot_ptr: usize, heap_bytes: usize) callconv(.c) i32;
    pub extern fn cairn_app_argc() callconv(.c) usize;
    pub extern fn cairn_app_arg(idx: usize, buf: ?[*]u8, cap: usize) callconv(.c) i64;
    pub extern fn cairn_app_is_interactive() callconv(.c) i32;
    pub extern fn cairn_app_exit(code: c_int) callconv(.c) noreturn;

    pub extern fn cairn_puts(s: [*:0]const u8) callconv(.c) i64;
    pub extern fn cairn_write(buf: ?[*]const u8, len: usize) callconv(.c) i64;
    pub extern fn cairn_read(buf: ?[*]u8, cap: usize) callconv(.c) i64;
    pub extern fn cairn_flush() callconv(.c) i64;

    pub extern fn cairn_store_get(name: [*:0]const u8, buf: ?[*]u8, cap: usize) callconv(.c) i64;
    pub extern fn cairn_store_put(name: [*:0]const u8, data: ?[*]const u8, len: usize) callconv(.c) i64;

    pub extern fn cairn_fs_read(path: [*:0]const u8, buf: ?[*]u8, cap: usize) callconv(.c) i64;
    pub extern fn cairn_fs_write(path: [*:0]const u8, data: ?[*]const u8, len: usize) callconv(.c) i64;

    pub extern fn cairn_clock_ns() callconv(.c) u64;
    pub extern fn cairn_sleep_ns(ns: u64) callconv(.c) void;
    pub extern fn cairn_sleep_ms(ms: u64) callconv(.c) void;

    pub extern fn cairn_cap_grant_count() callconv(.c) usize;
    pub extern fn cairn_cap_claim(grant_idx: usize, dst_slot: u32) callconv(.c) i64;
    pub extern fn cairn_cap_close(cap_slot: u32) callconv(.c) i64;

    pub extern fn cairn_alloc(size: usize, alignment: usize) callconv(.c) ?[*]u8;
    pub extern fn cairn_free(ptr: ?[*]u8, size: usize, alignment: usize) callconv(.c) void;
};

/// Direct single-trap `ring_enter(flags, min_complete, deadline_ns)` syscall
/// using native inline assembly on bare-metal `aarch64`, `x86_64`, and `riscv64`.
pub inline fn ringEnter(flags: u64, min_complete: u64, deadline_ns: u64) i64 {
    if (builtin.os.tag == .freestanding) {
        switch (builtin.cpu.arch) {
            .aarch64 => {
                const ret = asm volatile ("svc #0"
                    : [ret] "={x0}" (-> u64),
                    : [flags] "{x0}" (flags),
                      [min_complete] "{x1}" (min_complete),
                      [deadline_ns] "{x2}" (deadline_ns),
                    : .{ .memory = true }
                );
                return @bitCast(ret);
            },
            .x86_64 => {
                const ret = asm volatile ("syscall"
                    : [ret] "={rax}" (-> u64),
                    : [flags] "{rdi}" (flags),
                      [min_complete] "{rsi}" (min_complete),
                      [deadline_ns] "{rdx}" (deadline_ns),
                    : .{ .rcx = true, .r11 = true, .memory = true }
                );
                return @bitCast(ret);
            },
            .riscv64 => {
                const ret = asm volatile ("ecall"
                    : [ret] "={a0}" (-> u64),
                    : [flags] "{a0}" (flags),
                      [min_complete] "{a1}" (min_complete),
                      [deadline_ns] "{a2}" (deadline_ns),
                    : .{ .memory = true }
                );
                return @bitCast(ret);
            },
            else => {},
        }
    }
    return abi.cairn_ring_enter(flags, min_complete, deadline_ns);
}

/// Voluntarily yields the calling VCore's remaining time slice.
pub inline fn yield() void {
    _ = ringEnter(enter_flags.yield, 0, 0);
}

/// Returns the calling domain's numeric ID.
pub inline fn domainId() u32 {
    return abi.cairn_domain_id();
}

/// Flushes stdout, notifies the supervisor with `code`, and parks forever.
pub inline fn exit(code: i32) noreturn {
    abi.cairn_app_exit(@intCast(code));
}

/// `std.mem.Allocator` backed by Cairn's lazy demand-zero heap (`cairn_alloc` / `cairn_free`).
pub const Allocator = struct {
    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = std.mem.Allocator.noResize,
        .remap = std.mem.Allocator.noRemap,
        .free = freeFn,
    };

    var dummy_state: u8 = 0;

    /// Returns a `std.mem.Allocator` handle backed by `cairn_alloc` / `cairn_free`.
    pub fn allocator() std.mem.Allocator {
        return .{
            .ptr = @ptrCast(&dummy_state),
            .vtable = &vtable,
        };
    }

    fn allocFn(_: *anyopaque, len: usize, alignment: std.mem.Alignment, _: usize) ?[*]u8 {
        if (len == 0) return null;
        return abi.cairn_alloc(len, alignment.toByteUnits());
    }

    fn freeFn(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, _: usize) void {
        if (memory.len == 0) return;
        abi.cairn_free(memory.ptr, memory.len, alignment.toByteUnits());
    }
};

/// Buffered stdout and non-blocking stdin I/O.
pub const io = struct {
    /// Writes `bytes` to stdout, returning the number of bytes written.
    pub fn write(bytes: []const u8) Error!usize {
        if (bytes.len == 0) return 0;
        return checkSize(abi.cairn_write(bytes.ptr, bytes.len));
    }

    /// Writes all of `bytes` to stdout.
    pub fn writeAll(bytes: []const u8) Error!void {
        var offset: usize = 0;
        while (offset < bytes.len) {
            const n = try write(bytes[offset..]);
            if (n == 0) return Error.WouldBlock;
            offset += n;
        }
    }

    /// Writes a NUL-terminated string to stdout without appending a newline.
    pub fn puts(s: [:0]const u8) Error!usize {
        return checkSize(abi.cairn_puts(s.ptr));
    }

    /// Formats `fmt` with `args` into a stack buffer and writes the result to stdout.
    pub fn print(comptime fmt: []const u8, args: anytype) Error!void {
        var stack_buf: [512]u8 = undefined;
        const rendered = std.fmt.bufPrint(&stack_buf, fmt, args) catch return Error.Overflow;
        try writeAll(rendered);
    }

    /// Non-blocking read of up to `buf.len` bytes from stdin.
    pub fn read(buf: []u8) Error!usize {
        if (buf.len == 0) return 0;
        return checkSize(abi.cairn_read(buf.ptr, buf.len));
    }

    /// Flushes any buffered stdout bytes to the supervisor or console.
    pub fn flush() Error!void {
        return checkVoid(abi.cairn_flush());
    }
};

/// Named `cairn-store` object access (`cairn.proc.v1`).
pub const store = struct {
    /// Reads object `name` into `buf`, returning the populated subslice.
    pub fn get(name: [:0]const u8, buf: []u8) Error![]u8 {
        const ptr: ?[*]u8 = if (buf.len == 0) null else buf.ptr;
        const n = try checkSize(abi.cairn_store_get(name.ptr, ptr, buf.len));
        return buf[0..n];
    }

    /// Writes or creates object `name` with `data`.
    pub fn put(name: [:0]const u8, data: []const u8) Error!void {
        const ptr: ?[*]const u8 = if (data.len == 0) null else data.ptr;
        return checkVoid(abi.cairn_store_put(name.ptr, ptr, data.len));
    }
};

/// Filesystem file access (`cairn.proc.v1`).
pub const fs = struct {
    /// Reads file at `path` into `buf`, returning the populated subslice.
    pub fn read(path: [:0]const u8, buf: []u8) Error![]u8 {
        const ptr: ?[*]u8 = if (buf.len == 0) null else buf.ptr;
        const n = try checkSize(abi.cairn_fs_read(path.ptr, ptr, buf.len));
        return buf[0..n];
    }

    /// Writes `data` to file at `path`.
    pub fn write(path: [:0]const u8, data: []const u8) Error!void {
        const ptr: ?[*]const u8 = if (data.len == 0) null else data.ptr;
        return checkVoid(abi.cairn_fs_write(path.ptr, ptr, data.len));
    }
};

/// Monotonic kernel clock and VCore sleep helpers.
pub const time = struct {
    /// Returns the monotonic kernel timestamp in nanoseconds.
    pub inline fn nowNs() u64 {
        return abi.cairn_clock_ns();
    }

    /// Parks the calling VCore for at least `ns` nanoseconds.
    pub inline fn sleepNs(ns: u64) void {
        abi.cairn_sleep_ns(ns);
    }

    /// Parks the calling VCore for at least `ms` milliseconds.
    pub inline fn sleepMs(ms: u64) void {
        abi.cairn_sleep_ms(ms);
    }
};

/// Launch arguments, session flags, and pre-staged capability grants.
pub const env = struct {
    /// Returns the number of launch arguments.
    pub inline fn argc() usize {
        return abi.cairn_app_argc();
    }

    /// Copies the `idx`-th argument into `buf`, returning the argument slice
    /// (excluding the trailing NUL written into `buf`).
    pub fn arg(idx: usize, buf: []u8) Error![]u8 {
        const ptr: ?[*]u8 = if (buf.len == 0) null else buf.ptr;
        const n = try checkSize(abi.cairn_app_arg(idx, ptr, buf.len));
        return buf[0..n];
    }

    /// Returns `true` if launched in an interactive session.
    pub inline fn isInteractive() bool {
        return abi.cairn_app_is_interactive() != 0;
    }

    /// Returns the number of pre-staged capability grants.
    pub inline fn grantCount() usize {
        return abi.cairn_cap_grant_count();
    }

    /// Claims pre-staged capability grant `grant_idx` into CSpace slot `dst_slot`.
    pub fn claimGrant(grant_idx: usize, dst_slot: u32) Error!u32 {
        const slot = try checkSize(abi.cairn_cap_claim(grant_idx, dst_slot));
        return @intCast(slot);
    }
};

/// Capability slot lifecycle helpers.
pub const cap = struct {
    /// Closes CSpace slot `slot` synchronously via `OP_CAP_CLOSE`.
    pub fn close(slot: u32) Error!void {
        return checkVoid(abi.cairn_cap_close(slot));
    }
};

/// Exports `_start` (placed in `.text._start` on ELF targets) calling `cairn_app_init`
/// with `default_heap_bytes`, invoking `mainFn()`, and exiting cleanly via `cairn_app_exit`.
///
/// Usage:
/// ```zig
/// const cairn = @import("cairn");
/// comptime { cairn.entry(main); }
/// pub fn main() !void { ... }
/// ```
pub fn entry(comptime mainFn: anytype) void {
    entryWithHeap(mainFn, default_heap_bytes);
}

/// Same as `entry`, with an explicit lazy demand-zero heap reservation size (pass `0` to disable).
pub fn entryWithHeap(comptime mainFn: anytype, comptime heap_bytes: usize) void {
    const Wrapper = struct {
        fn run(boot_ptr: usize) noreturn {
            const init_rc = abi.cairn_app_init(boot_ptr, heap_bytes);
            if (init_rc < 0) {
                abi.cairn_app_exit(@intCast(init_rc));
            }

            const Ret = @typeInfo(@TypeOf(mainFn)).@"fn".return_type.?;
            const exit_code: c_int = switch (@typeInfo(Ret)) {
                .void => blk: {
                    mainFn();
                    break :blk 0;
                },
                .int => @intCast(mainFn()),
                .error_union => |eu| blk: {
                    if (mainFn()) |val| {
                        break :blk switch (@typeInfo(eu.payload)) {
                            .void => 0,
                            .int => @intCast(val),
                            else => @compileError("cairn.entry mainFn error-union payload must be void or an integer"),
                        };
                    } else |_| {
                        break :blk 1;
                    }
                },
                else => @compileError("cairn.entry mainFn must return void, an integer, !void, or !i32"),
            };

            abi.cairn_app_exit(exit_code);
        }

        fn startElf(boot_ptr: usize) linksection(".text._start") callconv(.c) noreturn {
            run(boot_ptr);
        }

        fn startOther(boot_ptr: usize) callconv(.c) noreturn {
            run(boot_ptr);
        }
    };

    if (builtin.object_format == .elf) {
        @export(&Wrapper.startElf, .{ .name = "_start", .section = ".text._start" });
    } else {
        @export(&Wrapper.startOther, .{ .name = "_start" });
    }
}
