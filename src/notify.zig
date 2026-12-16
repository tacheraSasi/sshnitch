//! ntfy delivery.
//!
//! We POST the message as the request body and carry the presentation details
//! in headers, which is the simplest ntfy publishing form and works against
//! ntfy.sh as well as self-hosted instances.

const std = @import("std");

const config = @import("config.zig");

pub const Kind = enum { login, probe };

pub const Event = struct {
    kind: Kind = .login,
    user: []const u8,
    ip: []const u8,
    hostname: []const u8,
    service: ?[]const u8 = null,
    tty: ?[]const u8 = null,
};

/// Title, Tags, Priority, Attach, Authorization.
pub const max_headers = 5;

pub const Headers = struct {
    items: [max_headers]std.http.Header = undefined,
    len: usize = 0,

    fn add(self: *Headers, header: std.http.Header) void {
        std.debug.assert(self.len < max_headers);
        self.items[self.len] = header;
        self.len += 1;
    }

    pub fn slice(self: *const Headers) []const std.http.Header {
        return self.items[0..self.len];
    }
};

pub const SendError = error{UnexpectedStatus};

pub fn send(
    gpa: std.mem.Allocator,
    io: std.Io,
    cfg: config.Config,
    event: Event,
) !void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Order matters only for readability; `Attach` is the banner image.
    const headers = try buildHeaders(arena, cfg, event);
    const body = try buildBody(arena, event);

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();

    const result = try client.fetch(.{
        .location = .{ .url = cfg.ntfy_url },
        .method = .POST,
        .payload = body,
        .extra_headers = headers.slice(),
        .headers = .{
            .content_type = .{ .override = "text/plain; charset=utf-8" },
        },
    });

    const code = @backingInt(result.status);
    if (code < 200 or code >= 300) return error.UnexpectedStatus;
}

pub fn buildHeaders(
    allocator: std.mem.Allocator,
    cfg: config.Config,
    event: Event,
) !Headers {
    var headers: Headers = .{};

    headers.add(.{
        .name = "Title",
        .value = try sanitizeHeader(allocator, try buildTitle(allocator, event)),
    });

    if (cfg.tags.len != 0) {
        headers.add(.{
            .name = "Tags",
            .value = try sanitizeHeader(allocator, cfg.tags),
        });
    }

    if (cfg.priority) |priority| {
        headers.add(.{
            .name = "Priority",
            .value = try allocator.print("{d}", .{priority}),
        });
    }

    if (cfg.attachment) |attachment| {
        if (attachment.len != 0) {
            headers.add(.{
                .name = "Attach",
                .value = try sanitizeHeader(allocator, attachment),
            });
        }
    }

    if (cfg.token) |token| {
        headers.add(.{
            .name = "Authorization",
            .value = try sanitizeHeader(
                allocator,
                try allocator.print("Bearer {s}", .{token}),
            ),
        });
    }

    return headers;
}

pub fn buildTitle(allocator: std.mem.Allocator, event: Event) ![]u8 {
    return switch (event.kind) {
        .login => allocator.print("SSH login: {s}", .{event.hostname}),
        .probe => allocator.print("sshnitch test: {s}", .{event.hostname}),
    };
}

pub fn buildBody(allocator: std.mem.Allocator, event: Event) ![]u8 {
    return switch (event.kind) {
        .login => {
            var suffix: []const u8 = "";
            if (event.service) |service| {
                suffix = try allocator.print(" ({s})", .{service});
            }
            defer allocator.free(suffix);
            return allocator.print(
                "{s} logged in from {s}\nhost: {s}{s}",
                .{ event.user, event.ip, event.hostname, suffix },
            );
        },
        .probe => allocator.print(
            "{s} logged in from {s}\nhost: {s}",
            .{ event.user, event.ip, event.hostname },
        ),
    };
}

/// Header values must never contain CR/LF or other control bytes; a username
/// or hostname containing them would otherwise split the request.
pub fn sanitizeHeader(allocator: std.mem.Allocator, value: []const u8) ![]u8 {
    const out = try allocator.dupe(u8, value);
    for (out) |*byte| {
        if (byte.* < 0x20 or byte.* == 0x7f) byte.* = ' ';
    }
    return out;
}

fn findHeader(headers: Headers, name: []const u8) ?[]const u8 {
    for (headers.slice()) |header| {
        if (std.mem.eql(u8, header.name, name)) return header.value;
    }
    return null;
}

test "login title and body" {
    const event = Event{
        .user = "alice",
        .ip = "203.0.113.7",
        .hostname = "web-1",
        .service = "sshd",
    };
    const title = try buildTitle(std.testing.allocator, event);
    defer std.testing.allocator.free(title);
    try std.testing.expectEqualStrings("SSH login: web-1", title);

    const body = try buildBody(std.testing.allocator, event);
    defer std.testing.allocator.free(body);
    try std.testing.expectEqualStrings(
        "alice logged in from 203.0.113.7\nhost: web-1 (sshd)",
        body,
    );
}

test "test message is clearly a test" {
    const event = Event{
        .kind = .probe,
        .user = "root",
        .ip = "local",
        .hostname = "web-1",
    };
    const title = try buildTitle(std.testing.allocator, event);
    defer std.testing.allocator.free(title);
    try std.testing.expectEqualStrings("sshnitch test: web-1", title);
}

test "header sanitising strips control bytes" {
    const dirty = "evil\r\nX-Injected: 1";
    const clean = try sanitizeHeader(std.testing.allocator, dirty);
    defer std.testing.allocator.free(clean);

    try std.testing.expect(std.mem.indexOfScalar(u8, clean, '\r') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, clean, '\n') == null);
    try std.testing.expect(std.mem.startsWith(u8, clean, "evil  X-Injected: 1"));
}

test "attachment is sent by default and can be disabled" {
    const event = Event{ .user = "a", .ip = "b", .hostname = "h" };

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const with_banner = try buildHeaders(arena, .{
        .ntfy_url = "https://ntfy.sh/x",
    }, event);
    try std.testing.expectEqualStrings(
        config.default_attachment_url,
        findHeader(with_banner, "Attach").?,
    );

    const without_banner = try buildHeaders(arena, .{
        .ntfy_url = "https://ntfy.sh/x",
        .attachment = null,
    }, event);
    try std.testing.expectEqual(@as(?[]const u8, null), findHeader(without_banner, "Attach"));

    const custom = try buildHeaders(arena, .{
        .ntfy_url = "https://ntfy.sh/x",
        .attachment = "https://example.com/banner.png",
    }, event);
    try std.testing.expectEqualStrings(
        "https://example.com/banner.png",
        findHeader(custom, "Attach").?,
    );
}

test "authorization header carries the bearer token" {
    const event = Event{ .user = "a", .ip = "b", .hostname = "h" };
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    const headers = try buildHeaders(arena_state.allocator(), .{
        .ntfy_url = "https://ntfy.sh/x",
        .token = "tk_123",
    }, event);
    try std.testing.expectEqualStrings("Bearer tk_123", findHeader(headers, "Authorization").?);
}
