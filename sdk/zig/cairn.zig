//! Cairn OS Native Freestanding Zig SDK.
//!
//! Wraps the pure-Cairn L0 C ABI (`sdk/cairn-c-rt`, `include/cairn.h`,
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

inline fn checkU64(rc: i64) Error!u64 {
    if (rc < 0) return errorFromCode(rc);
    return @intCast(rc);
}

/// Raw `extern "C"` symbols exported by `sdk/cairn-c-rt` (`libcairn_c_rt.a`).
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
    pub extern fn cairn_store_query(filter_ptr: ?[*]const u8, filter_len: usize, out_buf: ?[*]u8, out_cap: usize) callconv(.c) i64;
    pub extern fn cairn_store_tag(name_ptr: ?[*]const u8, name_len: usize, key_ptr: ?[*]const u8, key_len: usize, val_ptr: ?[*]const u8, val_len: usize) callconv(.c) i64;
    pub extern fn cairn_store_seal(name_ptr: ?[*]const u8, name_len: usize) callconv(.c) i64;
    pub extern fn cairn_store_delete(name_ptr: ?[*]const u8, name_len: usize) callconv(.c) i64;
    pub extern fn cairn_store_snap_create(label_ptr: ?[*]const u8, label_len: usize) callconv(.c) i64;
    pub extern fn cairn_store_rollback(label_ptr: ?[*]const u8, label_len: usize) callconv(.c) i64;

    pub extern fn cairn_fs_read(path: [*:0]const u8, buf: ?[*]u8, cap: usize) callconv(.c) i64;
    pub extern fn cairn_fs_write(path: [*:0]const u8, data: ?[*]const u8, len: usize) callconv(.c) i64;
    pub extern fn cairn_fs_mkdir(path_ptr: ?[*]const u8, path_len: usize) callconv(.c) i64;
    pub extern fn cairn_fs_remove(path_ptr: ?[*]const u8, path_len: usize) callconv(.c) i64;
    pub extern fn cairn_fs_stat(path_ptr: ?[*]const u8, path_len: usize, out_is_dir: ?*u8, out_size: ?*u64) callconv(.c) i64;
    pub extern fn cairn_fs_list_dir(path_ptr: ?[*]const u8, path_len: usize, out_buf: ?[*]u8, out_cap: usize) callconv(.c) i64;

    pub extern fn cairn_net_resolve(host_ptr: ?[*]const u8, host_len: usize, out_ip4: ?[*]u8) callconv(.c) i64;
    pub extern fn cairn_tcp_connect(ip4: ?[*]const u8, port: u16) callconv(.c) i64;
    pub extern fn cairn_tcp_listen(port: u16) callconv(.c) i64;
    pub extern fn cairn_tcp_accept(port: u16, max_polls: u32, out_peer_ip4: ?[*]u8, out_peer_port: ?*u16) callconv(.c) i64;
    pub extern fn cairn_tcp_read(conn_id: u32, out_buf: ?[*]u8, out_cap: usize) callconv(.c) i64;
    pub extern fn cairn_tcp_write(conn_id: u32, data_ptr: ?[*]const u8, data_len: usize) callconv(.c) i64;
    pub extern fn cairn_tcp_close(conn_id: u32) callconv(.c) i64;
    pub extern fn cairn_udp_send(dst_ip4: ?[*]const u8, dst_port: u16, src_port: u16, data_ptr: ?[*]const u8, data_len: usize) callconv(.c) i64;
    pub extern fn cairn_udp_recv(local_port: u16, out_buf: ?[*]u8, out_cap: usize, out_src_ip4: ?[*]u8, out_src_port: ?*u16) callconv(.c) i64;

    pub extern fn cairn_env_get(key_ptr: ?[*]const u8, key_len: usize, out_buf: ?[*]u8, out_cap: usize) callconv(.c) i64;
    pub extern fn cairn_env_set(key_ptr: ?[*]const u8, key_len: usize, val_ptr: ?[*]const u8, val_len: usize) callconv(.c) i64;
    pub extern fn cairn_env_remove(key_ptr: ?[*]const u8, key_len: usize) callconv(.c) i64;

    pub extern fn cairn_clock_ns() callconv(.c) u64;
    pub extern fn cairn_wall_clock_unix_secs() callconv(.c) u64;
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

/// Named `cairn-store` object, metadata tag, seal, and O(1) CoW snapshot access (`cairn.proc.v1`).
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

    /// Queries objects matching an optional `"key=value"` filter (`null` queries all),
    /// writing newline-delimited UTF-8 records `"name\tsize\tsealed\ttags\n"` into `buf`.
    pub fn query(filter: ?[]const u8, buf: []u8) Error![]u8 {
        const fptr: ?[*]const u8 = if (filter) |f| (if (f.len == 0) null else f.ptr) else null;
        const flen: usize = if (filter) |f| f.len else 0;
        const out_ptr: ?[*]u8 = if (buf.len == 0) null else buf.ptr;
        const n = try checkSize(abi.cairn_store_query(fptr, flen, out_ptr, buf.len));
        return buf[0..n];
    }

    /// Sets metadata tag `key=value` on named object `name`.
    pub fn tag(name: []const u8, key: []const u8, value: []const u8) Error!void {
        const nptr: ?[*]const u8 = if (name.len == 0) null else name.ptr;
        const kptr: ?[*]const u8 = if (key.len == 0) null else key.ptr;
        const vptr: [*]const u8 = if (value.len == 0) "".ptr else value.ptr;
        return checkVoid(abi.cairn_store_tag(nptr, name.len, kptr, key.len, vptr, value.len));
    }

    /// Removes metadata tag `key` from named object `name`.
    pub fn untag(name: []const u8, key: []const u8) Error!void {
        const nptr: ?[*]const u8 = if (name.len == 0) null else name.ptr;
        const kptr: ?[*]const u8 = if (key.len == 0) null else key.ptr;
        return checkVoid(abi.cairn_store_tag(nptr, name.len, kptr, key.len, null, 0));
    }

    /// Permanently seals named object `name` immutable.
    pub fn seal(name: []const u8) Error!void {
        const nptr: ?[*]const u8 = if (name.len == 0) null else name.ptr;
        return checkVoid(abi.cairn_store_seal(nptr, name.len));
    }

    /// Deletes unsealed named object `name`.
    pub fn delete(name: []const u8) Error!void {
        const nptr: ?[*]const u8 = if (name.len == 0) null else name.ptr;
        return checkVoid(abi.cairn_store_delete(nptr, name.len));
    }

    /// Creates an O(1) CoW snapshot named `label`, returning its snapshot ID (`txg`).
    pub fn snapCreate(label: []const u8) Error!u64 {
        const lptr: ?[*]const u8 = if (label.len == 0) null else label.ptr;
        return checkU64(abi.cairn_store_snap_create(lptr, label.len));
    }

    /// Atomically rolls back `cairn-store` to the named snapshot `label`.
    pub fn rollback(label: []const u8) Error!void {
        const lptr: ?[*]const u8 = if (label.len == 0) null else label.ptr;
        return checkVoid(abi.cairn_store_rollback(lptr, label.len));
    }
};

/// Filesystem file, directory, and metadata access (`cairn.proc.v1`).
pub const fs = struct {
    /// File or directory metadata returned by `fs.stat`.
    pub const Stat = struct {
        is_dir: bool,
        size: u64,
    };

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

    /// Creates a directory at `path`.
    pub fn mkdir(path: []const u8) Error!void {
        if (path.len == 0) return Error.InvalidArgument;
        return checkVoid(abi.cairn_fs_mkdir(path.ptr, path.len));
    }

    /// Removes a file or empty directory at `path`.
    pub fn remove(path: []const u8) Error!void {
        if (path.len == 0) return Error.InvalidArgument;
        return checkVoid(abi.cairn_fs_remove(path.ptr, path.len));
    }

    /// Queries metadata (`is_dir`, `size`) for `path`.
    pub fn stat(path: []const u8) Error!Stat {
        if (path.len == 0) return Error.InvalidArgument;
        var is_dir: u8 = 0;
        var size: u64 = 0;
        try checkVoid(abi.cairn_fs_stat(path.ptr, path.len, &is_dir, &size));
        return .{
            .is_dir = is_dir != 0,
            .size = size,
        };
    }

    /// Returns `true` if a file or directory exists at `path`.
    pub fn exists(path: []const u8) bool {
        if (path.len == 0) return false;
        return abi.cairn_fs_stat(path.ptr, path.len, null, null) == 0;
    }

    /// Lists directory entries at `path` into `buf` as newline-delimited UTF-8
    /// records `"name\tdir|file\tsize\n"`, returning the populated subslice.
    pub fn listDir(path: []const u8, buf: []u8) Error![]u8 {
        if (path.len == 0) return Error.InvalidArgument;
        const n = try checkSize(abi.cairn_fs_list_dir(path.ptr, path.len, buf.ptr, buf.len));
        return buf[0..n];
    }
};

/// Capability-scoped networking (`Ipv4Addr`, DNS `resolve`, `TcpStream`, `TcpListener`, `UdpSocket`).
pub const net = struct {
    /// Four-octet IPv4 address (`a.b.c.d`).
    pub const Ipv4Addr = struct {
        octets: [4]u8,

        pub const localhost: Ipv4Addr = .{ .octets = .{ 127, 0, 0, 1 } };
        pub const unspecified: Ipv4Addr = .{ .octets = .{ 0, 0, 0, 0 } };

        pub inline fn init(a: u8, b: u8, c: u8, d: u8) Ipv4Addr {
            return .{ .octets = .{ a, b, c, d } };
        }
    };

    /// Resolves a hostname (or IPv4 literal) to an `Ipv4Addr` via DNS.
    pub fn resolve(host: []const u8) Error!Ipv4Addr {
        if (host.len == 0) return Error.InvalidArgument;
        var out: [4]u8 = .{ 0, 0, 0, 0 };
        try checkVoid(abi.cairn_net_resolve(host.ptr, host.len, &out));
        return .{ .octets = out };
    }

    /// Connected TCP stream backed by Cairn's out-of-process network service.
    pub const TcpStream = struct {
        conn_id: u32,
        closed: bool = false,

        /// Opens an outbound TCP connection to `(addr, port)`.
        pub fn connect(addr: Ipv4Addr, port: u16) Error!TcpStream {
            const id = try checkSize(abi.cairn_tcp_connect(&addr.octets, port));
            return .{ .conn_id = @intCast(id), .closed = false };
        }

        /// Reads up to `buf.len` bytes from the stream (`0` indicates EOF).
        pub fn read(self: *TcpStream, buf: []u8) Error!usize {
            if (self.closed or buf.len == 0) return 0;
            return checkSize(abi.cairn_tcp_read(self.conn_id, buf.ptr, buf.len));
        }

        /// Writes bytes to the stream, returning the number of bytes sent.
        pub fn write(self: *TcpStream, data: []const u8) Error!usize {
            if (self.closed) return Error.InvalidArgument;
            if (data.len == 0) return 0;
            return checkSize(abi.cairn_tcp_write(self.conn_id, data.ptr, data.len));
        }

        /// Writes all of `data` to the stream across as many chunks as needed.
        pub fn writeAll(self: *TcpStream, data: []const u8) Error!void {
            var offset: usize = 0;
            while (offset < data.len) {
                const n = try self.write(data[offset..]);
                if (n == 0) return Error.WouldBlock;
                offset += n;
            }
        }

        /// Closes the stream (idempotent; suitable for `defer stream.close();`).
        pub fn close(self: *TcpStream) void {
            if (self.closed) return;
            self.closed = true;
            _ = abi.cairn_tcp_close(self.conn_id);
        }

        /// Closes the stream and propagates any transport error.
        pub fn closeChecked(self: *TcpStream) Error!void {
            if (self.closed) return;
            self.closed = true;
            return checkVoid(abi.cairn_tcp_close(self.conn_id));
        }
    };

    /// Result returned by `TcpListener.accept`.
    pub const AcceptedTcp = struct {
        stream: TcpStream,
        peer_ip: Ipv4Addr,
        peer_port: u16,
    };

    /// TCP listener bound to a local port.
    pub const TcpListener = struct {
        port: u16,

        /// Binds and begins listening on `port`.
        pub fn bind(port: u16) Error!TcpListener {
            try checkVoid(abi.cairn_tcp_listen(port));
            return .{ .port = port };
        }

        /// Accepts one incoming connection with an explicit poll budget.
        pub fn acceptTimeout(self: TcpListener, max_polls: u32) Error!AcceptedTcp {
            var peer_ip: [4]u8 = .{ 0, 0, 0, 0 };
            var peer_port: u16 = 0;
            const id = try checkSize(abi.cairn_tcp_accept(self.port, max_polls, &peer_ip, &peer_port));
            return .{
                .stream = .{ .conn_id = @intCast(id), .closed = false },
                .peer_ip = .{ .octets = peer_ip },
                .peer_port = peer_port,
            };
        }

        /// Accepts one incoming connection with the default poll budget.
        pub fn accept(self: TcpListener) Error!AcceptedTcp {
            return self.acceptTimeout(4_000);
        }
    };

    /// Result returned by `UdpSocket.recvFrom`.
    pub const UdpDatagram = struct {
        len: usize,
        src_ip: Ipv4Addr,
        src_port: u16,
    };

    /// UDP datagram socket bound to a local port.
    pub const UdpSocket = struct {
        local_port: u16,

        /// Creates a UDP socket bound to `local_port`.
        pub inline fn bind(local_port: u16) UdpSocket {
            return .{ .local_port = local_port };
        }

        /// Sends a UDP datagram to `(dst, dst_port)`.
        pub fn sendTo(self: UdpSocket, data: []const u8, dst: Ipv4Addr, dst_port: u16) Error!usize {
            const ptr: ?[*]const u8 = if (data.len == 0) null else data.ptr;
            return checkSize(abi.cairn_udp_send(&dst.octets, dst_port, self.local_port, ptr, data.len));
        }

        /// Receives a UDP datagram into `buf`, returning payload length and sender endpoint.
        pub fn recvFrom(self: UdpSocket, buf: []u8) Error!UdpDatagram {
            if (buf.len == 0) return Error.InvalidArgument;
            var src_ip: [4]u8 = .{ 0, 0, 0, 0 };
            var src_port: u16 = 0;
            const n = try checkSize(abi.cairn_udp_recv(self.local_port, buf.ptr, buf.len, &src_ip, &src_port));
            return .{
                .len = n,
                .src_ip = .{ .octets = src_ip },
                .src_port = src_port,
            };
        }
    };
};

/// Monotonic kernel clock, hardware RTC wall clock, and VCore sleep helpers.
pub const time = struct {
    /// Returns the monotonic kernel timestamp in nanoseconds.
    pub inline fn nowNs() u64 {
        return abi.cairn_clock_ns();
    }

    /// Returns wall-clock UTC Unix seconds read from the platform hardware RTC.
    pub inline fn wallClockUnixSecs() u64 {
        return abi.cairn_wall_clock_unix_secs();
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

/// Launch arguments, scoped domain environment, session flags, and pre-staged capability grants.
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

    /// Reads scoped environment variable `key` into `buf`, returning the populated subslice.
    pub fn get(key: []const u8, buf: []u8) Error![]u8 {
        if (key.len == 0) return Error.InvalidArgument;
        const out_ptr: ?[*]u8 = if (buf.len == 0) null else buf.ptr;
        const n = try checkSize(abi.cairn_env_get(key.ptr, key.len, out_ptr, buf.len));
        return buf[0..n];
    }

    /// Sets or updates scoped environment variable `key` in this domain's overlay.
    pub fn set(key: []const u8, value: []const u8) Error!void {
        if (key.len == 0) return Error.InvalidArgument;
        const vptr: [*]const u8 = if (value.len == 0) "".ptr else value.ptr;
        return checkVoid(abi.cairn_env_set(key.ptr, key.len, vptr, value.len));
    }

    /// Removes scoped environment variable `key` from this domain's effective environment.
    pub fn remove(key: []const u8) Error!void {
        if (key.len == 0) return Error.InvalidArgument;
        return checkVoid(abi.cairn_env_remove(key.ptr, key.len));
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
