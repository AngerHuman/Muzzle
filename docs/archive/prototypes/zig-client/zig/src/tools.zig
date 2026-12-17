const std = @import("std");
const Api = @import("api.zig").Api;
const json_util = @import("json_util.zig");

const secret_placeholder = "{{SECRET}}";
const redacted = "[REDACTED]";

/// `tools/list` payload. Kept byte-identical to the one produced by
/// clients/basic so both clients can be compared with a plain diff.
pub const list_json = std.mem.trimEnd(u8, @embedFile("tools.json"), " \t\r\n");

pub const Outcome = union(enum) {
    /// Text returned to the model. Either a raw string (plain mode) or a
    /// pretty-printed JSON document, exactly like clients/basic.
    text: []const u8,
    fail: []const u8,
};

pub fn execute(
    arena: std.mem.Allocator,
    io: std.Io,
    api: *Api,
    environ_map: *const std.process.Environ.Map,
    name: []const u8,
    args: std.json.Value,
) !Outcome {
    if (std.mem.eql(u8, name, "get_plain_secret")) return plain(arena, api, args);
    if (std.mem.eql(u8, name, "list_secrets")) return list(arena, api);
    if (std.mem.eql(u8, name, "inject_secret")) return inject(arena, io, api, environ_map, args);
    if (std.mem.eql(u8, name, "rest_request")) return rest(arena, api, args);

    return .{ .fail = try std.fmt.allocPrint(arena, "Tool {s} not found", .{name}) };
}

fn plain(arena: std.mem.Allocator, api: *Api, args: std.json.Value) !Outcome {
    const key = argString(args, "key") orelse return .{ .fail = "Key is required" };

    return switch (try getSecret(arena, api, key)) {
        .value => |secret| .{ .text = secret },
        .fail => |message| .{ .fail = message },
    };
}

fn list(arena: std.mem.Allocator, api: *Api) !Outcome {
    const response = try api.listSecrets(arena);

    const body = switch (response) {
        .fail => |message| return .{ .fail = message },
        .ok => |fetched| fetched.body,
    };

    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{}) catch {
        return .{ .fail = try invalidJson(arena, body) };
    };

    const items = switch (parsed) {
        .array => |array| array.items,
        else => return .{ .fail = "Invalid JSON response: expected an array" },
    };

    var out: std.Io.Writer.Allocating = .init(arena);
    if (items.len == 0) {
        try out.writer.writeAll("[]");
    } else {
        try out.writer.writeAll("[\n");
        for (items, 0..) |item, index| {
            try out.writer.writeAll("  ");
            try json_util.writeString(&out.writer, switch (item) {
                .string => |value| value,
                else => "",
            });
            if (index + 1 < items.len) {
                try out.writer.writeAll(",\n");
            } else {
                try out.writer.writeAll("\n");
            }
        }
        try out.writer.writeAll("]");
    }

    return .{ .text = out.written() };
}

fn inject(
    arena: std.mem.Allocator,
    io: std.Io,
    api: *Api,
    environ_map: *const std.process.Environ.Map,
    args: std.json.Value,
) !Outcome {
    const key = argString(args, "key") orelse return .{ .fail = "key is required" };
    const env_var = argString(args, "envVar") orelse return .{ .fail = "envVar is required" };
    const command = argString(args, "command") orelse return .{ .fail = "command is required" };

    const secret = switch (try getSecret(arena, api, key)) {
        .value => |value| value,
        .fail => |message| return .{ .fail = message },
    };

    const extra_args = try argStrings(arena, args, "args");

    const argv = try arena.alloc([]const u8, 1 + extra_args.len);
    argv[0] = command;
    for (extra_args, 0..) |value, index| argv[index + 1] = value;

    var environment = try environ_map.clone(arena);
    try environment.put(env_var, secret);

    const cwd = argString(args, "cwd");

    const result = std.process.run(arena, io, .{
        .argv = argv,
        .cwd = if (cwd) |path| .{ .path = path } else .inherit,
        .environ_map = &environment,
    }) catch |err| {
        return .{ .fail = try spawnFailure(arena, err, command) };
    };

    const exit_code: i64 = switch (result.term) {
        .exited => |code| @intCast(code),
        .signal => |signal| 128 + @as(i64, @intCast(@intFromEnum(signal))),
        .stopped => |signal| 128 + @as(i64, @intCast(@intFromEnum(signal))),
        .unknown => |code| @intCast(code),
    };

    var out: std.Io.Writer.Allocating = .init(arena);
    try out.writer.print("{{\n  \"exitCode\": {d},\n  \"stdout\": ", .{exit_code});
    try json_util.writeString(&out.writer, try json_util.redact(arena, result.stdout, secret));
    try out.writer.writeAll(",\n  \"stderr\": ");
    try json_util.writeString(&out.writer, try json_util.redact(arena, result.stderr, secret));
    try out.writer.writeAll("\n}");

    return .{ .text = out.written() };
}

fn rest(arena: std.mem.Allocator, api: *Api, args: std.json.Value) !Outcome {
    const key = argString(args, "key") orelse return .{ .fail = "key is required" };
    const url = argString(args, "url") orelse return .{ .fail = "url is required" };
    const method_name = argString(args, "method") orelse "GET";

    const method = parseMethod(method_name) orelse {
        return .{ .fail = try std.fmt.allocPrint(arena, "Unsupported HTTP method: {s}", .{method_name}) };
    };

    const secret = switch (try getSecret(arena, api, key)) {
        .value => |value| value,
        .fail => |message| return .{ .fail = message },
    };

    const resolved_url = try json_util.replaceAll(arena, url, secret_placeholder, secret);
    const headers = try resolveHeaders(arena, args, secret);
    const body = if (argString(args, "body")) |value|
        try json_util.replaceAll(arena, value, secret_placeholder, secret)
    else
        null;

    if (body != null and !method.requestHasBody()) {
        return .{ .fail = "fetch() request with GET/HEAD method cannot have body." };
    }

    const response = try api.fetch(arena, .{
        .url = resolved_url,
        .method = method,
        .headers = headers,
        .body = body,
    });
    const fetched = switch (response) {
        .fail => |message| return .{ .fail = try json_util.redact(arena, message, secret) },
        .ok => |value| value,
    };

    var out: std.Io.Writer.Allocating = .init(arena);
    try out.writer.print("{{\n  \"status\": {d},\n  \"statusText\": ", .{@intFromEnum(fetched.status)});
    try json_util.writeString(&out.writer, fetched.status.phrase() orelse "");
    try out.writer.writeAll(",\n  \"body\": ");
    try json_util.writeString(&out.writer, try json_util.redact(arena, fetched.body, secret));
    try out.writer.writeAll("\n}");

    return .{ .text = out.written() };
}

const Secret = union(enum) {
    value: []const u8,
    fail: []const u8,
};

fn getSecret(arena: std.mem.Allocator, api: *Api, key: []const u8) !Secret {
    const body = switch (try api.getSecret(arena, key)) {
        .fail => |message| return .{ .fail = message },
        .ok => |fetched| fetched.body,
    };

    const value = std.json.parseFromSliceLeaky([]const u8, arena, body, .{}) catch {
        return .{ .fail = try invalidJson(arena, body) };
    };

    return .{ .value = value };
}

fn resolveHeaders(
    arena: std.mem.Allocator,
    args: std.json.Value,
    secret: []const u8,
) ![]const std.http.Header {
    const object = switch (args) {
        .object => |value| value,
        else => return &.{},
    };

    const raw = object.get("headers") orelse return &.{};
    const headers = switch (raw) {
        .object => |value| value,
        else => return &.{},
    };

    const resolved = try arena.alloc(std.http.Header, headers.count());

    var iterator = headers.iterator();
    var index: usize = 0;
    while (iterator.next()) |entry| : (index += 1) {
        const value = switch (entry.value_ptr.*) {
            .string => |text| text,
            else => "",
        };
        resolved[index] = .{
            .name = entry.key_ptr.*,
            .value = try json_util.replaceAll(arena, value, secret_placeholder, secret),
        };
    }

    return resolved;
}

fn parseMethod(name: []const u8) ?std.http.Method {
    var buffer: [16]u8 = undefined;
    if (name.len == 0 or name.len > buffer.len) return null;

    for (name, 0..) |byte, index| buffer[index] = std.ascii.toUpper(byte);

    return std.meta.stringToEnum(std.http.Method, buffer[0..name.len]);
}

fn argString(args: std.json.Value, key: []const u8) ?[]const u8 {
    const object = switch (args) {
        .object => |value| value,
        else => return null,
    };

    const raw = object.get(key) orelse return null;

    return switch (raw) {
        .string => |value| value,
        else => null,
    };
}

fn argStrings(
    arena: std.mem.Allocator,
    args: std.json.Value,
    key: []const u8,
) ![]const []const u8 {
    const object = switch (args) {
        .object => |value| value,
        else => return &.{},
    };

    const raw = object.get(key) orelse return &.{};
    const items = switch (raw) {
        .array => |value| value.items,
        else => return &.{},
    };

    const values = try arena.alloc([]const u8, items.len);
    for (items, 0..) |item, index| {
        values[index] = switch (item) {
            .string => |value| value,
            else => "",
        };
    }

    return values;
}

fn invalidJson(arena: std.mem.Allocator, body: []const u8) ![]const u8 {
    return std.fmt.allocPrint(arena, "Invalid JSON response: {s}", .{json_util.truncate(body, 512)});
}

fn spawnFailure(arena: std.mem.Allocator, err: anyerror, command: []const u8) ![]const u8 {
    return switch (err) {
        error.FileNotFound => std.fmt.allocPrint(arena, "Executable not found in $PATH: \"{s}\"", .{command}),
        error.AccessDenied => std.fmt.allocPrint(arena, "Permission denied: {s}", .{command}),
        else => std.fmt.allocPrint(arena, "Failed to spawn command: {s}", .{@errorName(err)}),
    };
}
