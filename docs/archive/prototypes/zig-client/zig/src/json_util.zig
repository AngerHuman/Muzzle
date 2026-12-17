const std = @import("std");

/// Writes `text` as a JSON string literal, including the surrounding quotes.
///
/// Behaviour is meant to match `JSON.stringify` as used by clients/basic:
/// quote, backslash and control characters are escaped, and invalid UTF-8 is
/// replaced with U+FFFD.
pub fn writeString(out: *std.Io.Writer, text: []const u8) !void {
    try out.writeByte('"');

    var i: usize = 0;
    while (i < text.len) {
        const byte = text[i];
        switch (byte) {
            '"' => {
                try out.writeAll("\\\"");
                i += 1;
            },
            '\\' => {
                try out.writeAll("\\\\");
                i += 1;
            },
            0x08 => {
                try out.writeAll("\\b");
                i += 1;
            },
            0x09 => {
                try out.writeAll("\\t");
                i += 1;
            },
            0x0a => {
                try out.writeAll("\\n");
                i += 1;
            },
            0x0c => {
                try out.writeAll("\\f");
                i += 1;
            },
            0x0d => {
                try out.writeAll("\\r");
                i += 1;
            },
            0x00...0x07, 0x0b, 0x0e...0x1f => {
                try out.print("\\u{x:0>4}", .{byte});
                i += 1;
            },
            else => {
                if (byte < 0x80) {
                    try out.writeByte(byte);
                    i += 1;
                    continue;
                }

                const length = std.unicode.utf8ByteSequenceLength(byte) catch {
                    try out.writeAll("\u{FFFD}");
                    i += 1;
                    continue;
                };

                if (i + length > text.len) {
                    try out.writeAll("\u{FFFD}");
                    break;
                }

                const sequence = text[i..][0..length];
                if (std.unicode.utf8Decode(sequence)) |_| {
                    try out.writeAll(sequence);
                    i += length;
                } else |_| {
                    try out.writeAll("\u{FFFD}");
                    i += 1;
                }
            },
        }
    }

    try out.writeByte('"');
}

/// Replaces every non-empty occurrence of `needle` with `replacement`.
pub fn replaceAll(
    allocator: std.mem.Allocator,
    text: []const u8,
    needle: []const u8,
    replacement: []const u8,
) ![]u8 {
    if (needle.len == 0) return allocator.dupe(u8, text);

    var out: std.Io.Writer.Allocating = .init(allocator);

    var index: usize = 0;
    while (std.mem.indexOfPos(u8, text, index, needle)) |position| {
        try out.writer.writeAll(text[index..position]);
        try out.writer.writeAll(replacement);
        index = position + needle.len;
    }
    try out.writer.writeAll(text[index..]);

    return out.toOwnedSlice();
}

/// Same as `replaceAll` with a fixed `[REDACTED]` replacement, mirroring
/// `Tool.redactSecret` in clients/basic.
pub fn redact(allocator: std.mem.Allocator, text: []const u8, secret: []const u8) ![]u8 {
    return replaceAll(allocator, text, secret, "[REDACTED]");
}

pub fn truncate(text: []const u8, length: usize) []const u8 {
    return text[0..@min(text.len, length)];
}

fn expectJson(text: []const u8, expected: []const u8) !void {
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();

    try writeString(&out.writer, text);
    try std.testing.expectEqualStrings(expected, out.written());
}

test "writeString leaves plain text intact" {
    try expectJson("real_media_token_here", "\"real_media_token_here\"");
}

test "writeString escapes quotes, backslashes and control characters" {
    try expectJson("a\"b\\c", "\"a\\\"b\\\\c\"");
    try expectJson("line\nbreak\ttab", "\"line\\nbreak\\ttab\"");
    try expectJson("\x01", "\"\\u0001\"");
}

test "writeString replaces invalid UTF-8 with U+FFFD" {
    try expectJson("ok\xff", "\"ok\u{FFFD}\"");
}

test "replaceAll replaces every occurrence" {
    const result = try replaceAll(std.testing.allocator, "a-SECRET-b-SECRET", "SECRET", "[REDACTED]");
    defer std.testing.allocator.free(result);

    try std.testing.expectEqualStrings("a-[REDACTED]-b-[REDACTED]", result);
}

test "redact keeps text when the secret is empty" {
    const result = try redact(std.testing.allocator, "plain", "");
    defer std.testing.allocator.free(result);

    try std.testing.expectEqualStrings("plain", result);
}
