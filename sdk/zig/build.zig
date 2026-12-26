const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .aarch64,
            .os_tag = .freestanding,
            .abi = .none,
        },
    });
    const optimize = b.standardOptimizeOption(.{});

    const cairn_mod = b.addModule("cairn", .{
        .root_source_file = b.path("cairn.zig"),
        .target = target,
        .optimize = optimize,
        .red_zone = false,
        .pic = false,
    });

    const hello_mod = b.createModule(.{
        .root_source_file = b.path("examples/hello.zig"),
        .target = target,
        .optimize = optimize,
        .red_zone = false,
        .pic = false,
        .imports = &.{
            .{ .name = "cairn", .module = cairn_mod },
        },
    });

    const hello_obj = b.addObject(.{
        .name = "cairn-hello",
        .root_module = hello_mod,
    });
    // Ensure ELF `.text._start` section placement works uniformly across all 3 targets in Debug.
    hello_obj.use_llvm = true;

    const install_obj = b.addInstallFile(hello_obj.getEmittedBin(), "cairn-hello.o");
    b.getInstallStep().dependOn(&install_obj.step);
}
