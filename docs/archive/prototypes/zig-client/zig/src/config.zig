const std = @import("std");
const build_options = @import("build_options");

pub const Config = struct {
    base_url: []const u8,
    token: []const u8,
};

pub const LoadError = error{
    MissingBaseUrl,
    MissingToken,
};

/// Mirrors clients/basic/src/config.ts: values are normally baked in at build
/// time. As a developer convenience the environment is used when the binary was
/// built without `-Dbase-url` / `-Dtoken`.
pub fn load(environ_map: *const std.process.Environ.Map) LoadError!Config {
    const base_url = if (build_options.base_url.len > 0)
        build_options.base_url
    else
        (environ_map.get("BASE_URL") orelse "");

    const token = if (build_options.token.len > 0)
        build_options.token
    else
        (environ_map.get("TOKEN") orelse "");

    if (base_url.len == 0) return error.MissingBaseUrl;
    if (token.len == 0) return error.MissingToken;

    return .{ .base_url = base_url, .token = token };
}
