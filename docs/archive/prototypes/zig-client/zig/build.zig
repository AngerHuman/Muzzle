const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const base_url = b.option(
        []const u8,
        "base-url",
        "Muzzle server base URL to embed into the binary (same role as BASE_URL in clients/basic)",
    ) orelse "";
    const token = b.option(
        []const u8,
        "token",
        "Muzzle agent token to embed into the binary (same role as TOKEN in clients/basic)",
    ) orelse "";

    const options = b.addOptions();
    options.addOption([]const u8, "base_url", base_url);
    options.addOption([]const u8, "token", token);

    const module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = b.option(bool, "strip", "Strip debug info from the binary") orelse (optimize != .debug),
    });

    const exe = b.addExecutable(.{
        .name = "muzzle-client-zig",
        .root_module = module,
    });
    exe.root_module.addOptions("build_options", options);

    b.installArtifact(exe);

    const tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tests.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_tests = b.addRunArtifact(tests);
    b.step("test", "Run unit tests").dependOn(&run_tests.step);
}
