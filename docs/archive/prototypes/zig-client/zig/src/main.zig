const std = @import("std");
const config_mod = @import("config.zig");
const framing = @import("framing.zig");
const Api = @import("api.zig").Api;
const json_util = @import("json_util.zig");
const tools = @import("tools.zig");

const log_prefix = "[muzzle-mcp]";

const initialize_json =
    "{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"muzzle\",\"version\":\"1.0.0\"}}";

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;

    const config = config_mod.load(init.environ_map) catch |err| {
        logFmt(io, "{s} {s}\n", .{ log_prefix, switch (err) {
            error.MissingBaseUrl => "BASE_URL is required",
            error.MissingToken => "TOKEN is required",
        } });
        return 1;
    };

    var api = Api.init(gpa, io, config);
    defer api.deinit();

    var stdin_buffer: [64 * 1024]u8 = undefined;
    var stdin_reader = std.Io.File.stdin().readerStreaming(io, &stdin_buffer);
    const input = &stdin_reader.interface;

    var stdout_buffer: [16 * 1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writerStreaming(io, &stdout_buffer);
    const output = &stdout_writer.interface;

    var initialized = false;

    while (true) {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const result = framing.readLine(input, arena, framing.max_message_bytes) catch |err| {
            logFmt(io, "{s} Failed to read line: {s}\n", .{ log_prefix, @errorName(err) });
            return 1;
        };

        const line = switch (result) {
            .line => |value| value,
            .oversized => {
                logFmt(io, "{s} Incoming message exceeded {d} bytes, discarding\n", .{
                    log_prefix,
                    framing.max_message_bytes,
                });
                continue;
            },
            .eof => break,
        };

        handleLine(arena, io, output, &api, init.environ_map, &initialized, line) catch |err| {
            logFmt(io, "{s} Fatal: {s}\n", .{ log_prefix, @errorName(err) });
            return 1;
        };
    }

    return 0;
}

fn handleLine(
    arena: std.mem.Allocator,
    io: std.Io,
    out: *std.Io.Writer,
    api: *Api,
    environ_map: *const std.process.Environ.Map,
    initialized: *bool,
    line: []const u8,
) !void {
    const trimmed = std.mem.trim(u8, line, " \t\r");
    if (trimmed.len == 0) return;

    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, trimmed, .{}) catch {
        logFmt(io, "{s} Failed to parse: {s}\n", .{ log_prefix, json_util.truncate(trimmed, 200) });
        return;
    };

    const object = switch (parsed) {
        .object => |value| value,
        else => return,
    };

    const id: ?std.json.Value = object.get("id");
    const method: ?[]const u8 = switch (object.get("method") orelse std.json.Value.null) {
        .string => |value| value,
        else => null,
    };

    if (method == null) {
        if (id != null) try respondError(arena, io, out, id, -32601, "Unknown method: undefined");
        return;
    }

    const name = method.?;

    if (std.mem.eql(u8, name, "initialize")) {
        try respondResult(arena, io, out, id, initialize_json);
    } else if (std.mem.eql(u8, name, "notifications/initialized")) {
        initialized.* = true;
        logFmt(io, "{s} Server initialized\n", .{log_prefix});
    } else if (std.mem.eql(u8, name, "tools/list")) {
        try respondResult(arena, io, out, id, tools.list_json);
    } else if (std.mem.eql(u8, name, "tools/call")) {
        try handleToolCall(arena, io, out, api, environ_map, initialized.*, id, object);
    } else if (std.mem.eql(u8, name, "ping")) {
        if (id != null) try respondResult(arena, io, out, id, "{}");
    } else if (std.mem.eql(u8, name, "resources/list")) {
        if (id != null) try respondResult(arena, io, out, id, "{\"resources\":[]}");
    } else if (std.mem.eql(u8, name, "prompts/list")) {
        if (id != null) try respondResult(arena, io, out, id, "{\"prompts\":[]}");
    } else if (std.mem.eql(u8, name, "notifications/cancelled")) {
        if (id != null) try respondResult(arena, io, out, id, "{}");
    } else {
        if (id != null) {
            const message = try std.fmt.allocPrint(arena, "Unknown method: {s}", .{name});
            try respondError(arena, io, out, id, -32601, message);
        }
    }
}

fn handleToolCall(
    arena: std.mem.Allocator,
    io: std.Io,
    out: *std.Io.Writer,
    api: *Api,
    environ_map: *const std.process.Environ.Map,
    initialized: bool,
    id: ?std.json.Value,
    object: std.json.ObjectMap,
) !void {
    if (!initialized) {
        return respondError(arena, io, out, id, -32002, "Server not initialized");
    }

    var name: ?[]const u8 = null;
    var args: std.json.Value = .null;

    if (object.get("params")) |params| {
        switch (params) {
            .object => |value| {
                if (value.get("name")) |raw| switch (raw) {
                    .string => |text| name = text,
                    else => {},
                };
                if (value.get("arguments")) |arguments| args = arguments;
            },
            else => {},
        }
    }

    const tool_name = name orelse {
        return respondError(arena, io, out, id, -32000, "Tool undefined not found");
    };

    const outcome = try tools.execute(arena, io, api, environ_map, tool_name, args);

    switch (outcome) {
        .text => |text| try respondToolText(arena, io, out, id, text),
        .fail => |message| try respondError(arena, io, out, id, -32000, message),
    }
}

fn respondResult(
    arena: std.mem.Allocator,
    io: std.Io,
    out: *std.Io.Writer,
    id: ?std.json.Value,
    result_json: []const u8,
) !void {
    try respond(arena, io, out, id, "result", result_json);
}

fn respondError(
    arena: std.mem.Allocator,
    io: std.Io,
    out: *std.Io.Writer,
    id: ?std.json.Value,
    code: i32,
    message: []const u8,
) !void {
    var buffer: std.Io.Writer.Allocating = .init(arena);

    try buffer.writer.print("{{\"code\":{d},\"message\":", .{code});
    try json_util.writeString(&buffer.writer, message);
    try buffer.writer.writeAll("}");

    try respond(arena, io, out, id, "error", buffer.written());
}

fn respondToolText(
    arena: std.mem.Allocator,
    io: std.Io,
    out: *std.Io.Writer,
    id: ?std.json.Value,
    text: []const u8,
) !void {
    var buffer: std.Io.Writer.Allocating = .init(arena);

    try buffer.writer.writeAll("{\"content\":[{\"type\":\"text\",\"text\":");
    try json_util.writeString(&buffer.writer, text);
    try buffer.writer.writeAll("}]}");

    try respondResult(arena, io, out, id, buffer.written());
}

fn respond(
    arena: std.mem.Allocator,
    io: std.Io,
    out: *std.Io.Writer,
    id: ?std.json.Value,
    key: []const u8,
    value_json: []const u8,
) !void {
    var buffer: std.Io.Writer.Allocating = .init(arena);

    try buffer.writer.writeAll("{\"jsonrpc\":\"2.0\"");
    if (id) |value| {
        try buffer.writer.writeAll(",\"id\":");
        try std.json.Stringify.value(value, .{}, &buffer.writer);
    }
    try buffer.writer.writeAll(",\"");
    try buffer.writer.writeAll(key);
    try buffer.writer.writeAll("\":");
    try buffer.writer.writeAll(value_json);
    try buffer.writer.writeAll("}");

    const message = buffer.written();
    logFmt(io, "{s} >>> {s}\n", .{ log_prefix, json_util.truncate(message, 300) });

    try out.writeAll(message);
    try out.writeAll("\n");
    try out.flush();
}

fn logFmt(io: std.Io, comptime format: []const u8, args: anytype) void {
    var buffer: [4096]u8 = undefined;
    var writer = std.Io.File.stderr().writerStreaming(io, &buffer);

    writer.interface.print(format, args) catch return;
    writer.interface.flush() catch {};
}
