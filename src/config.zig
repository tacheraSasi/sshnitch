//! Configuration model, on-disk loading, and ntfy endpoint helpers.
//!
//! The config lives at /etc/sshnitch/config.json and is deliberately tiny:
//! it only needs to describe where to send alerts and what to ignore.

const std = @import("std");

pub const default_path = "/etc/sshnitch/config.json";
pub const default_server = "https://ntfy.sh";
pub const default_tags = "key,shield";
pub const default_timeout_seconds: u32 = 15;

/// High, not urgent: logins should surface without bypassing Do Not Disturb.
pub const default_priority: u8 = 4;

/// Image attached to every alert by default. ntfy's `Attach` header fetches
/// this server-side, so alerts carry a recognisable banner without bloating
/// the binary. Override per install with `--attachment`, disable with
/// `--no-attachment` (or `"attachment": null`).
pub const default_attachment_url = "https://i.chzbgr.com/full/10644381184/h344590AF";

/// Loopback traffic is noisy and almost never interesting on a server.
pub const default_ignore_ips: []const []const u8 = &.{ "127.0.0.1", "::1", "localhost" };

/// Upper bound on config file size; a config this large is a mistake.
pub const max_bytes: usize = 64 * 1024;

pub const Error = error{
    ConfigNotFound,
    ConfigTooLarge,
    EmptyUrl,
    InvalidUrl,
    InvalidTopic,
    InvalidPriority,
    InvalidTimeout,
    InvalidAttachment,
};

pub const Config = struct {
    /// Fully-qualified ntfy endpoint, for example "https://ntfy.sh/ekilie".
    /// There is deliberately no default: a shared topic would deliver every
    /// install's alerts to whoever guessed the name.
    ntfy_url: []const u8 = "",
    /// Optional bearer token for protected ntfy topics.
    token: ?[]const u8 = null,
    /// Remote image attached to alerts. null means text-only.
    attachment: ?[]const u8 = default_attachment_url,
    /// Peer addresses (exact or CIDR) that should never trigger an alert.
    ignore_ips: []const []const u8 = &.{},
    /// Usernames that should never trigger an alert.
    ignore_users: []const []const u8 = &.{},
    /// ntfy "Tags" header; emoji shortcodes render nicely in the app.
    tags: []const u8 = default_tags,
    /// ntfy priority, 1 (min) to 5 (max). null leaves the server default.
    priority: ?u8 = default_priority,
    /// Hard upper bound on how long a notification attempt may take.
    timeout_seconds: u32 = default_timeout_seconds,
};

pub const Loaded = struct {
    parsed: std.json.Parsed(Config),

    pub fn deinit(self: *Loaded) void {
        self.parsed.deinit();
    }

    pub fn value(self: *const Loaded) Config {
        return self.parsed.value;
    }
};

/// Parse and validate a config document. All strings borrow from `parsed`,
/// which the returned value owns.
pub fn parse(allocator: std.mem.Allocator, bytes: []const u8) !Loaded {
    var parsed = try std.json.parseFromSlice(Config, allocator, bytes, .{
        .ignore_unknown_fields = true,
        // Strings would otherwise borrow from `bytes`, which the caller is
        // free to release as soon as we return.
        .allocate = .alloc_always,
    });
    errdefer parsed.deinit();
    try validate(parsed.value);
    return .{ .parsed = parsed };
}

/// Read and parse the config file.
pub fn load(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !Loaded {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_bytes)) catch |err| switch (err) {
        error.FileNotFound => return error.ConfigNotFound,
        error.StreamTooLong => return error.ConfigTooLarge,
        else => |e| return e,
    };
    defer allocator.free(bytes);
    return parse(allocator, bytes);
}

pub fn toJson(allocator: std.mem.Allocator, cfg: Config) ![]u8 {
    return allocator.print("{f}\n", .{
        std.json.fmt(cfg, .{
            .whitespace = .indent_2,
            // Keep explicit nulls (attachment/token/priority) so a config that
            // disables the banner does not silently regain it when reloaded.
            .emit_null_optional_fields = true,
        }),
    });
}

pub fn validate(cfg: Config) Error!void {
    if (cfg.ntfy_url.len == 0) return error.EmptyUrl;
    if (!isHttpUrl(cfg.ntfy_url)) return error.InvalidUrl;

    for (cfg.ntfy_url) |c| {
        if (c <= 0x20 or c == 0x7f) return error.InvalidUrl;
    }

    if (cfg.priority) |p| {
        if (p < 1 or p > 5) return error.InvalidPriority;
    }

    if (cfg.attachment) |attachment| {
        if (attachment.len != 0) {
            if (!isHttpUrl(attachment)) return error.InvalidAttachment;
            for (attachment) |c| {
                if (c <= 0x20 or c == 0x7f) return error.InvalidAttachment;
            }
        }
    }

    if (cfg.timeout_seconds < 1 or cfg.timeout_seconds > 300) return error.InvalidTimeout;
}

pub fn isHttpUrl(url: []const u8) bool {
    return std.mem.startsWith(u8, url, "https://") or
        std.mem.startsWith(u8, url, "http://");
}

/// ntfy topic names are restricted to a conservative, URL-safe alphabet.
pub fn validateTopic(topic: []const u8) error{InvalidTopic}!void {
    if (topic.len == 0 or topic.len > 64) return error.InvalidTopic;
    for (topic) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '_' => {},
        else => return error.InvalidTopic,
    };
}

/// Join a server base URL and a topic into a full endpoint.
pub fn buildUrl(allocator: std.mem.Allocator, server: []const u8, topic: []const u8) ![]u8 {
    try validateTopic(topic);
    const base = std.mem.trimEnd(u8, server, "/");
    if (!isHttpUrl(base)) return error.InvalidUrl;
    return allocator.print("{s}/{s}", .{ base, topic });
}

pub const Endpoint = struct {
    server: []const u8,
    topic: []const u8,
};

/// Split "https://ntfy.sh/ekilie" into its server and topic halves.
pub fn splitEndpoint(url: []const u8) ?Endpoint {
    const scheme_end = std.mem.indexOf(u8, url, "://") orelse return null;
    const rest = url[scheme_end + 3 ..];
    const slash = std.mem.lastIndexOfScalar(u8, rest, '/') orelse return null;
    if (slash == 0 or slash + 1 >= rest.len) return null;
    return .{
        .server = url[0 .. scheme_end + 3 + slash],
        .topic = rest[slash + 1 ..],
    };
}

/// Topic names are effectively secrets, so status output only reveals a hint.
pub fn maskTopic(topic: []const u8) []const u8 {
    const keep = @min(topic.len, 2);
    return topic[0..keep];
}

test "parse a valid config" {
    const doc =
        \\{
        \\  "ntfy_url": "https://ntfy.sh/ekilie",
        \\  "token": "tk_secret",
        \\  "ignore_ips": ["10.0.0.0/8"],
        \\  "priority": 4
        \\}
    ;
    var loaded = try parse(std.testing.allocator, doc);
    defer loaded.deinit();

    const cfg = loaded.value();
    try std.testing.expectEqualStrings("https://ntfy.sh/ekilie", cfg.ntfy_url);
    try std.testing.expectEqualStrings("tk_secret", cfg.token.?);
    try std.testing.expectEqual(@as(?u8, 4), cfg.priority);
    try std.testing.expectEqual(@as(usize, 1), cfg.ignore_ips.len);
    try std.testing.expectEqual(default_timeout_seconds, cfg.timeout_seconds);
}

test "reject missing or malformed urls" {
    try std.testing.expectError(error.EmptyUrl, parse(std.testing.allocator, "{}"));
    try std.testing.expectError(
        error.InvalidUrl,
        parse(std.testing.allocator, "{\"ntfy_url\":\"ftp://example.com/x\"}"),
    );
    try std.testing.expectError(
        error.InvalidUrl,
        parse(std.testing.allocator, "{\"ntfy_url\":\"https://ntfy.sh/a b\"}"),
    );
}

test "reject out of range priority and timeout" {
    try std.testing.expectError(
        error.InvalidPriority,
        parse(std.testing.allocator, "{\"ntfy_url\":\"https://ntfy.sh/x\",\"priority\":9}"),
    );
    try std.testing.expectError(
        error.InvalidTimeout,
        parse(std.testing.allocator, "{\"ntfy_url\":\"https://ntfy.sh/x\",\"timeout_seconds\":0}"),
    );
}

test "build and split endpoint" {
    const url = try buildUrl(std.testing.allocator, "https://ntfy.sh/", "ekilie");
    defer std.testing.allocator.free(url);
    try std.testing.expectEqualStrings("https://ntfy.sh/ekilie", url);

    const ep = splitEndpoint(url).?;
    try std.testing.expectEqualStrings("https://ntfy.sh", ep.server);
    try std.testing.expectEqualStrings("ekilie", ep.topic);
}

test "topic validation" {
    try validateTopic("ekilie-ssh_01");
    try std.testing.expectError(error.InvalidTopic, validateTopic(""));
    try std.testing.expectError(error.InvalidTopic, validateTopic("has space"));
    try std.testing.expectError(error.InvalidTopic, validateTopic("slash/inside"));
}

test "mask leaves no more than two characters" {
    try std.testing.expectEqualStrings("ek", maskTopic("ekilie"));
    try std.testing.expectEqualStrings("a", maskTopic("a"));
    try std.testing.expectEqualStrings("", maskTopic(""));
}

test "attachment defaults, overrides, and can be disabled" {
    var with_default = try parse(std.testing.allocator, "{\"ntfy_url\":\"https://ntfy.sh/x\"}");
    defer with_default.deinit();
    try std.testing.expectEqualStrings(
        default_attachment_url,
        with_default.value().attachment.?,
    );

    var custom = try parse(
        std.testing.allocator,
        "{\"ntfy_url\":\"https://ntfy.sh/x\",\"attachment\":\"https://example.com/a.png\"}",
    );
    defer custom.deinit();
    try std.testing.expectEqualStrings("https://example.com/a.png", custom.value().attachment.?);

    var disabled = try parse(
        std.testing.allocator,
        "{\"ntfy_url\":\"https://ntfy.sh/x\",\"attachment\":null}",
    );
    defer disabled.deinit();
    try std.testing.expectEqual(@as(?[]const u8, null), disabled.value().attachment);
}

test "reject a non-http attachment" {
    try std.testing.expectError(
        error.InvalidAttachment,
        parse(
            std.testing.allocator,
            "{\"ntfy_url\":\"https://ntfy.sh/x\",\"attachment\":\"file:///etc/passwd\"}",
        ),
    );
}

test "disabling the attachment survives a json round trip" {
    const cfg = Config{ .ntfy_url = "https://ntfy.sh/x", .attachment = null };
    const json = try toJson(std.testing.allocator, cfg);
    defer std.testing.allocator.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"attachment\": null") != null);

    var loaded = try parse(std.testing.allocator, json);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(?[]const u8, null), loaded.value().attachment);
}

test "priority defaults to high" {
    var loaded = try parse(std.testing.allocator, "{\"ntfy_url\":\"https://ntfy.sh/x\"}");
    defer loaded.deinit();
    try std.testing.expectEqual(@as(?u8, default_priority), loaded.value().priority);
}
