const std = @import("std");

/// Matches the default of the official Go and Rust MCP SDKs
/// (`DefaultMaxLineLength` / `DEFAULT_MAX_LINE_LENGTH`).
pub const max_message_bytes: usize = 16 * 1024 * 1024;

pub const Line = union(enum) {
    /// A complete line without the trailing `\n`, owned by the caller's allocator.
    line: []u8,
    /// The line exceeded `max_bytes` and was discarded.
    oversized: void,
    eof: void,
};

/// Reads one newline-terminated message without ever buffering more than
/// `max_bytes` of it.
///
/// An oversized line is dropped and the reader is resynchronised to the next
/// `\n`, so the session stays usable — the same policy as the official Rust MCP
/// SDK. `read_until`-style APIs cannot be bounded: by the time the length is
/// known, the memory has already been committed.
pub fn readLine(
    reader: *std.Io.Reader,
    allocator: std.mem.Allocator,
    max_bytes: usize,
) !Line {
    var buffer: std.Io.Writer.Allocating = .init(allocator);
    var discarding = false;

    while (true) {
        if (reader.buffered().len == 0) {
            reader.fill(1) catch |err| switch (err) {
                error.EndOfStream => {
                    if (discarding) return .{ .oversized = {} };
                    if (buffer.written().len == 0) return .{ .eof = {} };
                    return .{ .line = try buffer.toOwnedSlice() };
                },
                else => return err,
            };
        }

        const available = reader.buffered();
        const newline = std.mem.indexOfScalar(u8, available, '\n');
        const data_len = if (newline) |index| index else available.len;
        const take = data_len + @intFromBool(newline != null);

        if (!discarding and buffer.written().len + data_len > max_bytes) {
            // Stop accumulating this line; keep consuming until its newline.
            discarding = true;
        }

        if (!discarding) try buffer.writer.writeAll(available[0..data_len]);

        reader.toss(take);

        if (newline != null) {
            if (discarding) return .{ .oversized = {} };
            return .{ .line = try buffer.toOwnedSlice() };
        }
    }
}

fn expectLine(result: Line, expected: []const u8) !void {
    switch (result) {
        .line => |line| try std.testing.expectEqualStrings(expected, line),
        .oversized => return error.UnexpectedOversized,
        .eof => return error.UnexpectedEof,
    }
}

fn expectOversized(result: Line) !void {
    switch (result) {
        .oversized => {},
        .line => return error.UnexpectedLine,
        .eof => return error.UnexpectedEof,
    }
}

fn expectEof(result: Line) !void {
    switch (result) {
        .eof => {},
        .line => return error.UnexpectedLine,
        .oversized => return error.UnexpectedOversized,
    }
}

test "reads several lines from one buffer" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var reader = std.Io.Reader.fixed("one\ntwo\n");
    try expectLine(try readLine(&reader, arena.allocator(), max_message_bytes), "one");
    try expectLine(try readLine(&reader, arena.allocator(), max_message_bytes), "two");
    try expectEof(try readLine(&reader, arena.allocator(), max_message_bytes));
}

test "accepts a line exactly at the limit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var reader = std.Io.Reader.fixed("abcd\n");
    try expectLine(try readLine(&reader, arena.allocator(), 4), "abcd");
}

test "drops an oversized line and resynchronises" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var reader = std.Io.Reader.fixed("aa\n0123456789\nbb\n");
    try expectLine(try readLine(&reader, arena.allocator(), 4), "aa");
    try expectOversized(try readLine(&reader, arena.allocator(), 4));
    try expectLine(try readLine(&reader, arena.allocator(), 4), "bb");
}

test "drops an oversized final line without a newline" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var reader = std.Io.Reader.fixed("0123456789");
    try expectOversized(try readLine(&reader, arena.allocator(), 4));
    try expectEof(try readLine(&reader, arena.allocator(), 4));
}

test "returns a trailing line without a newline at eof" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var reader = std.Io.Reader.fixed("abc");
    try expectLine(try readLine(&reader, arena.allocator(), max_message_bytes), "abc");
    try expectEof(try readLine(&reader, arena.allocator(), max_message_bytes));
}

test "empty input is eof" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var reader = std.Io.Reader.fixed("");
    try expectEof(try readLine(&reader, arena.allocator(), max_message_bytes));
}
