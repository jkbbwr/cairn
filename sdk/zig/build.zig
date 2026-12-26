const std = @import("std");

const CairnArch = enum {
    aarch64,
    x86_64,
    riscv64,

    fn rustTarget(self: CairnArch) []const u8 {
        return switch (self) {
            .aarch64 => "aarch64-unknown-none",
            .x86_64 => "x86_64-unknown-none",
            .riscv64 => "riscv64gc-unknown-none-elf",
        };
    }

    fn linkerScriptRel(self: CairnArch) []const u8 {
        return switch (self) {
            .aarch64 => "../../userspace/linker-aarch64.ld",
            .x86_64 => "../../userspace/linker-x86_64.ld",
            .riscv64 => "../../userspace/linker-riscv64.ld",
        };
    }

    fn defaultTargetQuery(self: CairnArch) std.Target.Query {
        return switch (self) {
            .aarch64 => .{
                .cpu_arch = .aarch64,
                .os_tag = .freestanding,
                .abi = .none,
            },
            .x86_64 => .{
                .cpu_arch = .x86_64,
                .os_tag = .freestanding,
                .abi = .none,
                .cpu_features_sub = std.Target.x86.featureSet(&.{ .mmx, .sse, .sse2 }),
            },
            .riscv64 => .{
                .cpu_arch = .riscv64,
                .os_tag = .freestanding,
                .abi = .none,
                .cpu_features_add = std.Target.riscv.featureSet(&.{ .m, .a, .f, .d, .c }),
            },
        };
    }
};

fn inferArch(cpu_arch: std.Target.Cpu.Arch) CairnArch {
    return switch (cpu_arch) {
        .aarch64 => .aarch64,
        .x86_64 => .x86_64,
        .riscv64 => .riscv64,
        else => @panic("unsupported Cairn CPU arch (expected aarch64, x86_64, or riscv64)"),
    };
}

pub fn build(b: *std.Build) void {
    // Optional Cairn architecture shorthand (`-Darch=aarch64|x86_64|riscv64`).
    // Standard `-Dtarget=...` / `-Dcpu=...` options remain fully supported for
    // `scripts/build-sdk-examples.sh` compatibility.
    const arch_opt = b.option(
        CairnArch,
        "arch",
        "Target Cairn architecture shorthand (aarch64, x86_64, riscv64)",
    );

    const target = if (arch_opt) |a|
        b.resolveTargetQuery(a.defaultTargetQuery())
    else
        b.standardTargetOptions(.{
            .default_target = .{
                .cpu_arch = .aarch64,
                .os_tag = .freestanding,
                .abi = .none,
            },
        });
    const optimize = b.standardOptimizeOption(.{});
    const arch = arch_opt orelse inferArch(target.result.cpu.arch);

    const source_opt = b.option(
        []const u8,
        "source",
        "Zig application entry source file (default: examples/hello.zig)",
    );
    const name_opt = b.option(
        []const u8,
        "name",
        "Output ELF base name for the `link` step (default: hello-zig)",
    ) orelse "hello-zig";
    const cairn_rt_opt = b.option(
        []const u8,
        "cairn-rt",
        "Path to libcairn_c_rt.a (default: ../../build/sdk-rt-target/<rust-target>/release/libcairn_c_rt.a)",
    );

    const cairn_mod = b.addModule("cairn", .{
        .root_source_file = b.path("cairn.zig"),
        .target = target,
        .optimize = optimize,
        .red_zone = false,
        .pic = true,
    });

    const app_source: std.Build.LazyPath = if (source_opt) |src|
        .{ .cwd_relative = src }
    else
        b.path("examples/hello.zig");

    const app_mod = b.createModule(.{
        .root_source_file = app_source,
        .target = target,
        .optimize = optimize,
        .red_zone = false,
        .pic = true,
        .imports = &.{
            .{ .name = "cairn", .module = cairn_mod },
        },
    });

    // Default step: emit relocatable `cairn-hello.o` (used by `scripts/build-sdk-examples.sh`).
    const hello_obj = b.addObject(.{
        .name = "cairn-hello",
        .root_module = app_mod,
    });
    // Ensure ELF `.text._start` section placement works uniformly across all 3 targets in Debug.
    hello_obj.use_llvm = true;

    const install_obj = b.addInstallFile(hello_obj.getEmittedBin(), "cairn-hello.o");
    b.getInstallStep().dependOn(&install_obj.step);

    // `zig build link` step: link a standalone Cairn PIE `.elf` directly with
    // `userspace/linker-<arch>.ld` and `libcairn_c_rt.a`.
    //
    // Build `libcairn_c_rt.a` first (if not already present):
    //   scripts/build-sdk-examples.sh <arch>
    // or pass an explicit archive path via `-Dcairn-rt=/path/to/libcairn_c_rt.a`.
    const link_step = b.step(
        "link",
        "Link a standalone Cairn PIE .elf with userspace/linker-<arch>.ld and libcairn_c_rt.a",
    );

    const rt_lazy: std.Build.LazyPath = if (cairn_rt_opt) |p|
        .{ .cwd_relative = p }
    else
        b.path(b.fmt("../../build/sdk-rt-target/{s}/release/libcairn_c_rt.a", .{arch.rustTarget()}));

    const elf_name = b.fmt("{s}.elf", .{name_opt});
    const exe_mod = b.createModule(.{
        .root_source_file = app_source,
        .target = target,
        .optimize = optimize,
        .red_zone = false,
        .pic = true,
        .strip = true,
        .imports = &.{
            .{ .name = "cairn", .module = cairn_mod },
        },
    });
    const exe = b.addExecutable(.{
        .name = elf_name,
        .root_module = exe_mod,
        .use_llvm = true,
        .use_lld = true,
    });
    exe.pie = true;
    exe.entry = .{ .symbol_name = "_start" };
    exe.link_gc_sections = true;
    exe.link_z_max_page_size = 0x1000;
    exe.setLinkerScript(b.path(arch.linkerScriptRel()));
    exe_mod.addObjectFile(rt_lazy);

    const install_exe = b.addInstallArtifact(exe, .{});
    link_step.dependOn(&install_exe.step);

    // If `-Dcairn-rt=...` was explicitly specified, also attach ELF linking to the default step.
    if (cairn_rt_opt != null) {
        b.getInstallStep().dependOn(&install_exe.step);
    }
}
