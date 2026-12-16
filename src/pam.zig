//! PAM / sshrc hook installation.
//!
//! The text handling is pure so it can be tested without touching the real PAM
//! stack. The rule is simple: never add a second sshnitch line, never touch a
//! commented line, and otherwise append the hook once.

const std = @import("std");

pub const pam_sshd_path = "/etc/pam.d/sshd";
pub const sshrc_path = "/etc/ssh/sshrc";

/// Any uncommented line containing this string counts as already installed.
pub const marker = "sshnitch";

pub const max_bytes: usize = 256 * 1024;

pub const Ensure = struct {
    content: []u8,
    changed: bool,
};

/// Return `content` with `hook` appended unless the file already has a hook.
pub fn ensureHookLine(
    allocator: std.mem.Allocator,
    content: []const u8,
    hook: []const u8,
) !Ensure {
    if (hasHook(content)) {
        return .{ .content = try allocator.dupe(u8, content), .changed = false };
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, content);
    if (content.len != 0 and content[content.len - 1] != '\n') {
        try out.append(allocator, '\n');
    }
    try out.appendSlice(allocator, hook);
    if (hook.len == 0 or hook[hook.len - 1] != '\n') {
        try out.append(allocator, '\n');
    }

    return .{ .content = try out.toOwnedSlice(allocator), .changed = true };
}

/// Whether an active (non-comment) line already references sshnitch.
pub fn hasHook(content: []const u8) bool {
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0) continue;
        if (line[0] == '#') continue;
        if (std.mem.indexOf(u8, line, marker) != null) return true;
    }
    return false;
}

pub fn pamLine(allocator: std.mem.Allocator, binary: []const u8) ![]u8 {
    return allocator.print(
        "session optional pam_exec.so quiet {s}",
        .{binary},
    );
}

pub fn sshrcLine(allocator: std.mem.Allocator, binary: []const u8) ![]u8 {
    return allocator.print("{s} hook >/dev/null 2>&1", .{binary});
}

test "append a hook to a pam file" {
    const original =
        \\#%PAM-1.0
        \\@include common-auth
        \\
    ;
    const hook = "session optional pam_exec.so quiet /usr/local/bin/sshnitch";

    const result = try ensureHookLine(std.testing.allocator, original, hook);
    defer std.testing.allocator.free(result.content);

    try std.testing.expect(result.changed);
    try std.testing.expectEqualStrings(original ++ hook ++ "\n", result.content);
}

test "adding twice is a no-op" {
    const first = try ensureHookLine(
        std.testing.allocator,
        "session required pam_unix.so\n",
        "session optional pam_exec.so quiet /usr/local/bin/sshnitch",
    );
    defer std.testing.allocator.free(first.content);

    const second = try ensureHookLine(std.testing.allocator, first.content, "ignored");
    defer std.testing.allocator.free(second.content);

    try std.testing.expect(!second.changed);
    try std.testing.expectEqualStrings(first.content, second.content);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, second.content, "sshnitch"));
}

test "missing trailing newline is repaired" {
    const result = try ensureHookLine(std.testing.allocator, "# empty", "/bin/sshnitch");
    defer std.testing.allocator.free(result.content);
    try std.testing.expectEqualStrings("# empty\n/bin/sshnitch\n", result.content);
}

test "nothing is appended to an empty file but the hook" {
    const result = try ensureHookLine(std.testing.allocator, "", "/bin/sshnitch");
    defer std.testing.allocator.free(result.content);
    try std.testing.expectEqualStrings("/bin/sshnitch\n", result.content);
}

test "comments do not count as installed" {
    try std.testing.expect(!hasHook("# session optional pam_exec.so quiet /usr/local/bin/sshnitch\n"));
    try std.testing.expect(hasHook("session optional pam_exec.so quiet /usr/local/bin/sshnitch\n"));
    try std.testing.expect(hasHook("  /usr/local/bin/sshnitch hook >/dev/null 2>&1\n"));
}

test "hook line builders" {
    const pam = try pamLine(std.testing.allocator, "/usr/local/bin/sshnitch");
    defer std.testing.allocator.free(pam);
    try std.testing.expectEqualStrings(
        "session optional pam_exec.so quiet /usr/local/bin/sshnitch",
        pam,
    );

    const sshrc = try sshrcLine(std.testing.allocator, "/usr/local/bin/sshnitch");
    defer std.testing.allocator.free(sshrc);
    try std.testing.expectEqualStrings(
        "/usr/local/bin/sshnitch hook >/dev/null 2>&1",
        sshrc,
    );
}
