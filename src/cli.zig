//! Command line surface: init, test, status.

const std = @import("std");
const config = @import("config.zig");
const notify = @import("notify.zig");
const pam = @import("pam.zig");
const fsx = @import("fsx.zig");

pub const version = "0.1.1";

const Writer = std.Io.Writer;
const Environ = std.process.Environ.Map;
const ArgList = []const [:0]const u8;

const default_binary = "/usr/local/bin/sshnitch";

const CliError = error{
    MissingValue,
    UnknownOption,
    MissingTopic,
    NotRoot,
    UnsupportedMode,
    ConfigExists,
    PamFileMissing,
};

const Mode = enum { pam, sshrc };

const InitOptions = struct {
    server: []const u8 = config.default_server,
    topic: ?[]const u8 = null,
    token: ?[]const u8 = null,
    attachment: ?[]const u8 = config.default_attachment_url,
    priority: ?u8 = config.default_priority,
    mode: Mode = .pam,
    force: bool = false,
    dry_run: bool = false,
    binary: []const u8 = default_binary,
    config_path: []const u8 = config.default_path,
};

pub fn run(
    gpa: std.mem.Allocator,
    io: std.Io,
    out: *Writer,
    env: *const Environ,
    args: ArgList,
) u8 {
    if (args.len < 2) {
        usage(out);
        return 2;
    }

    const command = args[1];
    if (eq(command, "init")) return cmdInit(gpa, io, out, args[2..]);
    if (eq(command, "test")) return cmdTest(gpa, io, out, env, args[2..]);
    if (eq(command, "status")) return cmdStatus(gpa, io, out, args[2..]);
    if (eq(command, "help") or eq(command, "--help") or eq(command, "-h")) {
        usage(out);
        return 0;
    }
    if (eq(command, "version") or eq(command, "--version") or eq(command, "-V")) {
        out.print("sshnitch {s}\n", .{version}) catch {};
        return 0;
    }

    out.print("sshnitch: unknown command '{s}'\n\n", .{command}) catch {};
    usage(out);
    return 2;
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

fn cmdInit(
    gpa: std.mem.Allocator,
    io: std.Io,
    out: *Writer,
    args: ArgList,
) u8 {
    return cmdInitImpl(gpa, io, out, args) catch |err| return fail(out, err);
}

fn cmdInitImpl(
    gpa: std.mem.Allocator,
    io: std.Io,
    out: *Writer,
    args: ArgList,
) !u8 {
    var opts = InitOptions{};
    var ignore: std.ArrayList([]const u8) = .empty;
    defer ignore.deinit(gpa);

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];

        if (eq(arg, "--help") or eq(arg, "-h")) {
            initUsage(out);
            return 0;
        }
        if (eq(arg, "--force")) {
            opts.force = true;
            continue;
        }
        if (eq(arg, "--dry-run")) {
            opts.dry_run = true;
            continue;
        }
        if (eq(arg, "--no-attachment")) {
            opts.attachment = null;
            continue;
        }

        if (try optValue(args, &i, "--server")) |value| {
            opts.server = value;
            continue;
        }
        if (try optValue(args, &i, "--topic")) |value| {
            opts.topic = value;
            continue;
        }
        if (try optValue(args, &i, "--token")) |value| {
            opts.token = value;
            continue;
        }
        if (try optValue(args, &i, "--attachment")) |value| {
            opts.attachment = if (value.len == 0) null else value;
            continue;
        }
        if (try optValue(args, &i, "--priority")) |value| {
            opts.priority = std.fmt.parseInt(u8, value, 10) catch
                return error.InvalidPriority;
            continue;
        }
        if (try optValue(args, &i, "--ignore")) |value| {
            try ignore.append(gpa, value);
            continue;
        }
        if (try optValue(args, &i, "--binary")) |value| {
            opts.binary = value;
            continue;
        }
        if (try optValue(args, &i, "--config")) |value| {
            opts.config_path = value;
            continue;
        }
        if (try optValue(args, &i, "--mode")) |value| {
            opts.mode = if (eq(value, "pam"))
                .pam
            else if (eq(value, "sshrc"))
                .sshrc
            else
                return error.UnsupportedMode;
            continue;
        }

        return error.UnknownOption;
    }

    const topic = opts.topic orelse return error.MissingTopic;
    const url = try config.buildUrl(gpa, opts.server, topic);
    defer gpa.free(url);

    if (!opts.dry_run and std.c.geteuid() != 0) return error.NotRoot;

    const hook_path = switch (opts.mode) {
        .pam => pam.pam_sshd_path,
        .sshrc => pam.sshrc_path,
    };
    const hook = switch (opts.mode) {
        .pam => try pam.pamLine(gpa, opts.binary),
        .sshrc => try pam.sshrcLine(gpa, opts.binary),
    };
    defer gpa.free(hook);

    const cfg = config.Config{
        .ntfy_url = url,
        .token = opts.token,
        .attachment = opts.attachment,
        .priority = opts.priority,
        .ignore_ips = if (ignore.items.len != 0) ignore.items else config.default_ignore_ips,
    };
    try config.validate(cfg);
    const json = try config.toJson(gpa, cfg);
    defer gpa.free(json);

    if (opts.dry_run) {
        try out.print("config file: {s}\n{s}\n", .{ opts.config_path, json });
        try out.print("hook ({s}): {s}\n  {s}\n", .{
            @tagName(opts.mode),
            hook_path,
            hook,
        });
        return 0;
    }

    if (!opts.force and pathExists(io, opts.config_path)) return error.ConfigExists;

    try fsx.writeAtomic(io, opts.config_path, json, 0o600);

    const existing_optional = try fsx.readOptional(gpa, io, hook_path, pam.max_bytes);
    defer if (existing_optional) |bytes| gpa.free(bytes);
    const existing = existing_optional orelse "";

    if (opts.mode == .pam and existing_optional == null) return error.PamFileMissing;

    const ensured = try pam.ensureHookLine(gpa, existing, hook);
    defer gpa.free(ensured.content);

    if (ensured.changed) {
        if (existing.len != 0) {
            const backup = try gpa.print("{s}.sshnitch.bak", .{hook_path});
            defer gpa.free(backup);
            try fsx.writeAtomic(io, backup, existing, 0o600);
        }
        try fsx.writeAtomic(io, hook_path, ensured.content, 0o644);
    }

    try out.print("config   {s}\n", .{opts.config_path});
    try out.print("endpoint ", .{});
    try printEndpoint(out, url);
    try out.print("attach   {s}\n", .{
        if (opts.attachment) |attachment| attachment else "none",
    });
    if (opts.priority) |priority| {
        try out.print("priority {d}\n", .{priority});
    } else {
        try out.print("priority default\n", .{});
    }
    if (ensured.changed) {
        try out.print("hook     {s} ({s})\n", .{ hook_path, @tagName(opts.mode) });
    } else {
        try out.print("hook     already present in {s}\n", .{hook_path});
    }
    try out.print("\nRun `sudo sshnitch test` to verify delivery.\n", .{});

    return 0;
}

// ---------------------------------------------------------------------------
// test
// ---------------------------------------------------------------------------

fn cmdTest(
    gpa: std.mem.Allocator,
    io: std.Io,
    out: *Writer,
    env: *const Environ,
    args: ArgList,
) u8 {
    return cmdTestImpl(gpa, io, out, env, args) catch |err| return fail(out, err);
}

fn cmdTestImpl(
    gpa: std.mem.Allocator,
    io: std.Io,
    out: *Writer,
    env: *const Environ,
    args: ArgList,
) !u8 {
    var user_override: ?[]const u8 = null;
    var ip_override: ?[]const u8 = null;
    var hostname_override: ?[]const u8 = null;
    var priority_override: ?u8 = null;
    var config_path: []const u8 = config.default_path;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (eq(arg, "--help") or eq(arg, "-h")) {
            testUsage(out);
            return 0;
        }
        if (try optValue(args, &i, "--user")) |value| {
            user_override = value;
            continue;
        }
        if (try optValue(args, &i, "--ip")) |value| {
            ip_override = value;
            continue;
        }
        if (try optValue(args, &i, "--priority")) |value| {
            priority_override = std.fmt.parseInt(u8, value, 10) catch
                return error.InvalidPriority;
            continue;
        }
        if (try optValue(args, &i, "--hostname")) |value| {
            hostname_override = value;
            continue;
        }
        if (try optValue(args, &i, "--config")) |value| {
            config_path = value;
            continue;
        }
        return error.UnknownOption;
    }

    var loaded = config.load(gpa, io, config_path) catch |err| switch (err) {
        error.ConfigNotFound => {
            try out.print(
                "sshnitch: no config at {s}.\nRun `sudo sshnitch init --topic <topic>` first.\n",
                .{config_path},
            );
            return 1;
        },
        else => return err,
    };
    defer loaded.deinit();
    var cfg = loaded.value();
    if (priority_override) |priority| cfg.priority = priority;
    try config.validate(cfg);

    var host_buffer: [std.posix.HOST_NAME_MAX]u8 = undefined;
    const hostname = hostname_override orelse
        (std.posix.gethostname(&host_buffer) catch "this-host");

    const event = notify.Event{
        .kind = .probe,
        .user = user_override orelse env.get("USER") orelse env.get("LOGNAME") orelse "unknown",
        .ip = ip_override orelse "127.0.0.1",
        .hostname = hostname,
    };

    _ = std.c.alarm(@intCast(@min(cfg.timeout_seconds, 120)));

    notify.send(gpa, io, cfg, event) catch |err| {
        try out.print("sshnitch: test notification failed: {s}\n", .{@errorName(err)});
        return 1;
    };

    try out.print("test notification sent to ", .{});
    try printEndpoint(out, cfg.ntfy_url);
    return 0;
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

fn cmdStatus(
    gpa: std.mem.Allocator,
    io: std.Io,
    out: *Writer,
    args: ArgList,
) u8 {
    return cmdStatusImpl(gpa, io, out, args) catch |err| return fail(out, err);
}

fn cmdStatusImpl(
    gpa: std.mem.Allocator,
    io: std.Io,
    out: *Writer,
    args: ArgList,
) !u8 {
    var config_path: []const u8 = config.default_path;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (eq(arg, "--help") or eq(arg, "-h")) {
            statusUsage(out);
            return 0;
        }
        if (try optValue(args, &i, "--config")) |value| {
            config_path = value;
            continue;
        }
        return error.UnknownOption;
    }

    try out.print("sshnitch {s}\n\n", .{version});
    try out.print("config {s}\n", .{config_path});

    if (config.load(gpa, io, config_path)) |loaded_const| {
        var loaded = loaded_const;
        defer loaded.deinit();
        const cfg = loaded.value();

        try out.print("  endpoint ", .{});
        try printEndpoint(out, cfg.ntfy_url);
        try out.print("  attach   {s}\n", .{
            if (cfg.attachment) |attachment| attachment else "none",
        });
        if (cfg.priority) |priority| {
            try out.print("  priority {d}\n", .{priority});
        } else {
            try out.print("  priority default\n", .{});
        }
        try out.print("  token    {s}\n", .{if (cfg.token != null) "set" else "not set"});
        try out.print("  ignore   {d} address rule(s), {d} user rule(s)\n", .{
            cfg.ignore_ips.len,
            cfg.ignore_users.len,
        });
        try out.print("  timeout  {d}s\n", .{cfg.timeout_seconds});
    } else |err| {
        try out.print("  {s}\n", .{describe(err)});
    }

    try out.print("\nhooks\n", .{});
    reportHook(gpa, io, out, "PAM  ", pam.pam_sshd_path);
    reportHook(gpa, io, out, "sshrc", pam.sshrc_path);

    try out.print("\nuser     {s}\n", .{
        if (std.c.geteuid() == 0) "root" else "unprivileged",
    });

    return 0;
}

fn reportHook(
    gpa: std.mem.Allocator,
    io: std.Io,
    out: *Writer,
    label: []const u8,
    path: []const u8,
) void {
    const bytes = fsx.readOptional(gpa, io, path, pam.max_bytes) catch null;
    defer if (bytes) |b| gpa.free(b);

    if (bytes) |content| {
        out.print("  {s} {s}: {s}\n", .{
            label,
            path,
            if (pam.hasHook(content)) "installed" else "not installed",
        }) catch {};
    } else {
        out.print("  {s} {s}: missing\n", .{ label, path }) catch {};
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn optValue(
    args: ArgList,
    index: *usize,
    name: []const u8,
) error{MissingValue}!?[]const u8 {
    const arg = args[index.*];
    if (eq(arg, name)) {
        if (index.* + 1 >= args.len) return error.MissingValue;
        index.* += 1;
        return args[index.*];
    }
    if (arg.len > name.len and
        std.mem.startsWith(u8, arg, name) and
        arg[name.len] == '=')
    {
        return arg[name.len + 1 ..];
    }
    return null;
}

fn pathExists(io: std.Io, path: []const u8) bool {
    std.Io.Dir.cwd().access(io, path, .{ .read = true }) catch return false;
    return true;
}

fn printEndpoint(out: *Writer, url: []const u8) !void {
    if (config.splitEndpoint(url)) |endpoint| {
        try out.print("{s}/{s}***\n", .{ endpoint.server, config.maskTopic(endpoint.topic) });
    } else {
        try out.print("{s}\n", .{url});
    }
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn fail(out: *Writer, err: anyerror) u8 {
    out.print("sshnitch: {s}\n", .{describe(err)}) catch {};
    return 1;
}

fn describe(err: anyerror) []const u8 {
    return switch (err) {
        error.ConfigNotFound => "no configuration found; run `sudo sshnitch init --topic <topic>`",
        error.ConfigTooLarge => "config file is too large",
        error.NotRoot => "must run as root (try sudo)",
        error.MissingTopic => "missing --topic",
        error.MissingValue => "an option is missing its value",
        error.UnknownOption => "unknown option (see `sshnitch init --help`)",
        error.UnsupportedMode => "--mode must be 'pam' or 'sshrc'",
        error.ConfigExists => "config already exists (use --force to overwrite)",
        error.PamFileMissing => "cannot find /etc/pam.d/sshd",
        error.InvalidTopic => "topic must be 1-64 characters of A-Z a-z 0-9 - _",
        error.InvalidUrl => "server must be an http:// or https:// URL",
        error.InvalidAttachment => "attachment must be an http:// or https:// URL",
        error.EmptyUrl => "missing endpoint URL",
        error.InvalidPriority => "priority must be between 1 and 5",
        error.InvalidTimeout => "timeout must be between 1 and 300 seconds",
        error.AccessDenied, error.PermissionDenied => "permission denied (try sudo)",
        else => @errorName(err),
    };
}

fn usage(out: *Writer) void {
    out.print(
        \\sshnitch {s} - SSH login alerts over ntfy
        \\
        \\Usage:
        \\  sudo sshnitch init --topic <topic> [options]
        \\  sudo sshnitch test [--user <name>] [--ip <addr>]
        \\       sshnitch status
        \\
        \\Commands:
        \\  init     write the config and install a PAM (or sshrc) hook
        \\  test     send a notification using the current config
        \\  status   show config and hook state
        \\  version  print the version
        \\
        \\Run `sshnitch <command> --help` for command specific options.
        \\
    , .{version}) catch {};
}

fn initUsage(out: *Writer) void {
    out.print(
        \\Usage: sudo sshnitch init --topic <topic> [options]
        \\
        \\Options:
        \\  --topic <name>     ntfy topic (required)
        \\  --server <url>     ntfy server base (default https://ntfy.sh)
        \\  --token <token>    bearer token for protected topics
        \\  --attachment <url> image attached to alerts (default: project banner)
        \\  --no-attachment    publish text-only alerts
        \\  --priority <1-5>   ntfy priority (default: server default)
        \\  --mode <pam|sshrc> hook style to install (default pam)
        \\  --ignore <ip/cidr> repeatable; skip alerts for this address
        \\  --binary <path>    installed binary path (default /usr/local/bin/sshnitch)
        \\  --config <path>    config path (default /etc/sshnitch/config.json)
        \\  --force            overwrite an existing config
        \\  --dry-run          print what would change, write nothing
        \\
    , .{}) catch {};
}

fn testUsage(out: *Writer) void {
    out.print(
        \\Usage: sshnitch test [options]
        \\
        \\Options:
        \\  --user <name>     username to show in the test message
        \\  --ip <addr>       address to show in the test message
        \\  --hostname <name> hostname to show (default: this machine)
        \\  --priority <1-5>   override ntfy priority for this message
        \\  --config <path>   config path (default /etc/sshnitch/config.json)
        \\
    , .{}) catch {};
}

fn statusUsage(out: *Writer) void {
    out.print(
        \\Usage: sshnitch status [--config <path>]
        \\
    , .{}) catch {};
}
