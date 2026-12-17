const std = @import("std");
const Config = @import("config.zig").Config;

pub const Fetched = struct {
    status: std.http.Status,
    body: []u8,
};

pub const Response = union(enum) {
    ok: Fetched,
    fail: []const u8,
};

pub const Request = struct {
    url: []const u8,
    method: std.http.Method = .GET,
    headers: []const std.http.Header = &.{},
    body: ?[]const u8 = null,
};

/// HTTP counterpart of clients/basic/src/api/http.ts.
pub const Api = struct {
    config: Config,
    client: std.http.Client,

    pub fn init(gpa: std.mem.Allocator, io: std.Io, config: Config) Api {
        return .{
            .config = config,
            .client = .{ .allocator = gpa, .io = io },
        };
    }

    pub fn deinit(self: *Api) void {
        self.client.deinit();
    }

    /// Lists secret keys. Mirrors `HttpApi.list`.
    pub fn listSecrets(self: *Api, arena: std.mem.Allocator) !Response {
        const url = try std.fmt.allocPrint(arena, "{s}/_temp/secret", .{self.config.base_url});
        return self.authenticatedGet(arena, url);
    }

    /// Fetches a secret value. Mirrors `HttpApi.get`.
    pub fn getSecret(self: *Api, arena: std.mem.Allocator, key: []const u8) !Response {
        const url = try std.fmt.allocPrint(arena, "{s}/_temp/secret/{s}", .{ self.config.base_url, key });
        return self.authenticatedGet(arena, url);
    }

    /// Performs an arbitrary request. Used by the `rest_request` tool.
    pub fn fetch(self: *Api, arena: std.mem.Allocator, request: Request) !Response {
        var buffer: std.Io.Writer.Allocating = .init(arena);

        const response = self.client.fetch(.{
            .location = .{ .url = request.url },
            .method = request.method,
            .payload = request.body,
            .extra_headers = request.headers,
            .response_writer = &buffer.writer,
        }) catch |err| {
            return .{ .fail = try networkMessage(arena, err) };
        };

        return .{ .ok = .{
            .status = response.status,
            .body = try buffer.toOwnedSlice(),
        } };
    }

    fn authenticatedGet(self: *Api, arena: std.mem.Allocator, url: []const u8) !Response {
        const headers = [_]std.http.Header{
            .{ .name = "content-type", .value = "application/json" },
            .{ .name = "x-token", .value = self.config.token },
        };

        const response = try self.fetch(arena, .{
            .url = url,
            .method = .GET,
            .headers = &headers,
        });

        return switch (response) {
            .fail => response,
            .ok => |fetched| if (isSuccess(fetched.status))
                response
            else
                .{ .fail = try statusMessage(arena, fetched) },
        };
    }
};

fn isSuccess(status: std.http.Status) bool {
    const code = @intFromEnum(status);
    return code >= 200 and code < 300;
}

/// Keeps transport error text close to the messages Bun's fetch produces, so
/// both clients are comparable.
fn networkMessage(arena: std.mem.Allocator, err: anyerror) ![]const u8 {
    return switch (err) {
        error.ConnectionRefused => "ECONNREFUSED: Unable to connect. Is the computer able to access the url?",
        error.ConnectionResetByPeer => "ECONNRESET: The connection was reset by the server.",
        error.NetworkUnreachable => "ENETUNREACH: A network error occurred.",
        error.HostUnreachable => "EHOSTUNREACH: A network error occurred.",
        error.TemporaryNameServerFailure, error.NameServerFailure, error.UnknownHostName => "ENOTFOUND: Unable to resolve the hostname.",
        error.Timeout => "ETIMEDOUT: The operation timed out.",
        else => try std.fmt.allocPrint(arena, "network error: {s}", .{@errorName(err)}),
    };
}

fn statusMessage(arena: std.mem.Allocator, fetched: Fetched) ![]u8 {
    const phrase = fetched.status.phrase() orelse "";
    return std.fmt.allocPrint(arena, "HTTP {d} {s}: {s}", .{
        @intFromEnum(fetched.status),
        phrase,
        fetched.body,
    });
}
