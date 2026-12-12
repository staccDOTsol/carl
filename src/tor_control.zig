//! Minimal Tor ControlPort client for creating ephemeral v3 hidden services.
//!
//! Carl uses `ADD_ONION NEW:ED25519-V3` to obtain a `.onion` hostname and
//! tears it down with `DEL_ONION` on shutdown. Authentication uses the
//! cookie file from a local `tor` instance.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Net = std.Io.net;
const Stream = Net.Stream;
const HostName = Net.HostName;
const posix = std.posix;
const IpAddress = Net.IpAddress;

const log = std.log.scoped(.tor);

/// Bound on control-connection reads/writes so a port that accepts but never
/// replies (something other than Tor) can't wedge the caller indefinitely.
const control_timeout_secs: i64 = 10;

pub const Error = error{
    ConnectFailed,
    AuthFailed,
    CommandFailed,
    InvalidResponse,
    BadOnionHost,
    OutOfMemory,
};

pub const HiddenService = struct {
    io: std.Io,
    allocator: Allocator,
    stream: Stream,
    service_id: []const u8,
    onion_host: []const u8,
    onion_port: u16,
    /// Base64 key blob (`ED25519-V3:...`) from the ADD_ONION reply. Present
    /// for freshly generated services (NEW:), absent when re-added with an
    /// existing key. Persist it to keep the same .onion address across
    /// restarts (the mirror store does exactly that in onion_key.txt).
    private_key: ?[]const u8 = null,

    pub fn deinit(self: *HiddenService) void {
        self.delOnion() catch |err| {
            log.warn("DEL_ONION failed: {}", .{err});
        };
        self.allocator.free(self.service_id);
        self.allocator.free(self.onion_host);
        if (self.private_key) |pk| self.allocator.free(pk);
        self.stream.close(self.io);
    }

    fn delOnion(self: *HiddenService) !void {
        var cmd_buf: [128]u8 = undefined;
        const cmd = std.fmt.bufPrint(
            &cmd_buf,
            "DEL_ONION {s}\r\n",
            .{self.service_id},
        ) catch return;

        sendCommand(self.io, self.stream, cmd) catch return;

        var reply_buf: [4096]u8 = undefined;
        _ = readReply(self.io, self.stream, &reply_buf) catch return;
    }
};

pub const Options = struct {
    home: ?[]const u8 = null,
    /// `host:port` for the ControlPort (default `127.0.0.1:9051`).
    control_addr: []const u8 = "127.0.0.1:9051",
    /// Path to the control cookie file (default `~/.tor/control_auth_cookie`).
    cookie_path: ?[]const u8 = null,
    /// Local BitTorrent listen port (HiddenServicePort target).
    local_port: u16,
    /// Virtual port exposed on the onion (default 80).
    onion_port: u16 = 80,
    /// Existing v3 key blob (`ED25519-V3:<base64>`, exactly as returned in an
    /// earlier ADD_ONION `PrivateKey=` reply). When set, the service is
    /// re-created with that key — same .onion address, stable across restarts.
    /// When null, a fresh service is generated (NEW:ED25519-V3).
    existing_key: ?[]const u8 = null,
};

/// Create a v3 hidden service forwarding `onion_port` → `127.0.0.1:local_port`.
/// With `opts.existing_key` set, re-creates the service bound to that key
/// instead of generating a fresh one (verified: tor replies with the SAME
/// ServiceID, so the .onion address is stable across restarts).
pub fn addOnion(
    io: std.Io,
    allocator: Allocator,
    opts: Options,
) Error!HiddenService {
    const stream = connectControl(io, opts.control_addr) catch return error.ConnectFailed;
    errdefer stream.close(io);

    const cookie_path = opts.cookie_path orelse defaultCookiePath(allocator, opts.home) catch return error.AuthFailed;
    defer if (opts.cookie_path == null) allocator.free(cookie_path);

    authenticate(io, allocator, stream, cookie_path) catch return error.AuthFailed;

    // 512: existing_key blobs are ~100 chars; keep headroom.
    var cmd_buf: [512]u8 = undefined;
    const cmd = if (opts.existing_key) |key|
        std.fmt.bufPrint(
            &cmd_buf,
            "ADD_ONION {s} Port={d},127.0.0.1:{d}\r\n",
            .{ key, opts.onion_port, opts.local_port },
        ) catch return error.CommandFailed
    else
        std.fmt.bufPrint(
            &cmd_buf,
            "ADD_ONION NEW:ED25519-V3 Port={d},127.0.0.1:{d}\r\n",
            .{ opts.onion_port, opts.local_port },
        ) catch return error.CommandFailed;
    sendCommand(io, stream, cmd) catch return error.CommandFailed;

    const reply = readReplyAlloc(io, allocator, stream) catch |e| {
        log.err("ADD_ONION reply read failed: {} (cmd was: {s})", .{ e, cmd });
        return e;
    };
    log.debug("ADD_ONION raw reply: {s}", .{reply});
    defer allocator.free(reply);

    const service_id = parseServiceId(allocator, reply) catch return error.InvalidResponse;
    errdefer allocator.free(service_id);

    // Optional: freshly generated services carry the key blob for persistence.
    // A re-add with an existing key has no PrivateKey line (verified live).
    const private_key = parsePrivateKey(allocator, reply) catch null;

    const onion_host = std.fmt.allocPrint(allocator, "{s}.onion", .{service_id}) catch return error.OutOfMemory;
    errdefer allocator.free(onion_host);

    if (!isValidV3OnionHost(onion_host)) {
        allocator.free(service_id);
        allocator.free(onion_host);
        if (private_key) |pk| allocator.free(pk);
        return error.BadOnionHost;
    }

    log.info("tor hidden service {s}:{d} -> 127.0.0.1:{d}", .{
        onion_host, opts.onion_port, opts.local_port,
    });

    return .{
        .io = io,
        .allocator = allocator,
        .stream = stream,
        .service_id = service_id,
        .onion_host = onion_host,
        .onion_port = opts.onion_port,
        .private_key = private_key,
    };
}

fn defaultCookiePath(
    allocator: Allocator,
    home: ?[]const u8,
) ![]const u8 {
    const value = home orelse return error.AuthFailed;

    return std.fmt.allocPrint(
        allocator,
        "{s}/.tor/control_auth_cookie",
        .{value},
    );
}

fn boundedControlConnect(
    io: std.Io,
    host: []const u8,
    port: u16,
) !Stream {
    const host_name =
        HostName.init(host) catch return error.ConnectFailed;

    var canonical_name_buffer: [HostName.max_len]u8 = undefined;
    var lookup_buffer: [16]HostName.LookupResult = undefined;
    var lookup_queue: std.Io.Queue(HostName.LookupResult) =
        .init(&lookup_buffer);

    host_name.lookup(io, &lookup_queue, .{
        .port = port,
        .canonical_name_buffer = &canonical_name_buffer,
    }) catch return error.ConnectFailed;

    while (lookup_queue.getOneUncancelable(io)) |result| {
        switch (result) {
            .address => |address| switch (address) {
                .ip4 => {
                    if (connectControlIp4(address)) |stream| {
                        return stream;
                    }
                },
                .ip6 => {},
            },
            .canonical_name => {},
        }
    } else |err| switch (err) {
        error.Closed => {},
    }

    return error.ConnectFailed;
}

fn connectControlIp4(address: IpAddress) ?Stream {
    const ip4 = switch (address) {
        .ip4 => |addr| addr,
        .ip6 => return null,
    };

    const sock = std.c.socket(
        std.posix.AF.INET,
        std.posix.SOCK.STREAM,
        std.posix.IPPROTO.TCP,
    );

    if (sock < 0) return null;

    var socket_owned = true;
    defer {
        if (socket_owned) {
            _ = std.c.close(sock);
        }
    }

    _ = std.c.fcntl(
        sock,
        std.c.F.SETFD,
        @as(c_int, std.posix.FD_CLOEXEC),
    );

    const flags = std.c.fcntl(
        sock,
        std.c.F.GETFL,
        @as(c_int, 0),
    );
    if (flags < 0) return null;

    var o: std.c.O = @bitCast(@as(u32, @intCast(flags)));
    o.NONBLOCK = true;

    _ = std.c.fcntl(
        sock,
        std.c.F.SETFL,
        @as(c_int, @bitCast(o)),
    );

    const posix_addr = std.posix.sockaddr.in{
        .port = std.mem.nativeToBig(u16, ip4.port),
        .addr = @bitCast(ip4.bytes),
    };

    const rc = std.c.connect(
        sock,
        @ptrCast(&posix_addr),
        @sizeOf(std.posix.sockaddr.in),
    );

    if (rc != 0) switch (std.posix.errno(rc)) {
        .AGAIN, .INPROGRESS => {
            var pfd = [_]std.posix.pollfd{.{
                .fd = sock,
                .events = std.posix.POLL.OUT,
                .revents = 0,
            }};

            const ready = std.posix.poll(
                &pfd,
                @intCast(control_timeout_secs * 1000),
            ) catch return null;

            if (ready == 0) return null;

            var socket_error: c_int = 0;
            var socket_error_len: std.c.socklen_t = @sizeOf(c_int);

            if (std.c.getsockopt(
                sock,
                std.c.SOL.SOCKET,
                std.c.SO.ERROR,
                &socket_error,
                &socket_error_len,
            ) != 0 or socket_error != 0) {
                return null;
            }
        },
        else => return null,
    };

    o.NONBLOCK = false;

    _ = std.c.fcntl(
        sock,
        std.c.F.SETFL,
        @as(c_int, @bitCast(o)),
    );

    socket_owned = false;

    return .{
        .socket = .{
            .handle = sock,
            .address = address,
        },
    };
}

fn connectControl(
    io: std.Io,
    addr_str: []const u8,
) !Stream {
    const colon =
        std.mem.lastIndexOfScalar(u8, addr_str, ':') orelse
        return error.ConnectFailed;

    const host = addr_str[0..colon];
    const port = std.fmt.parseUnsigned(
        u16,
        addr_str[colon + 1 ..],
        10,
    ) catch return error.ConnectFailed;

    if (!isLoopbackControlHost(host)) {
        log.err(
            "refusing non-loopback Tor control host '{s}' (use 127.0.0.1 or localhost)",
            .{host},
        );
        return error.ConnectFailed;
    }

    const stream = boundedControlConnect(
        io,
        host,
        port,
    ) catch return error.ConnectFailed;

    // Preserve Carl's existing read/write timeout behavior.
    const tv = posix.timeval{
        .sec = control_timeout_secs,
        .usec = 0,
    };

    posix.setsockopt(
        stream.socket.handle,
        posix.SOL.SOCKET,
        posix.SO.RCVTIMEO,
        std.mem.asBytes(&tv),
    ) catch {};

    posix.setsockopt(
        stream.socket.handle,
        posix.SOL.SOCKET,
        posix.SO.SNDTIMEO,
        std.mem.asBytes(&tv),
    ) catch {};

    return stream;
}

fn authenticate(
    io: std.Io,
    allocator: Allocator,
    stream: Stream,
    cookie_path: []const u8,
) !void {
    const cookie = std.Io.Dir.cwd().readFileAlloc(
        io,
        cookie_path,
        allocator,
        .limited(256),
    ) catch return error.AuthFailed;
    defer allocator.free(cookie);

    if (cookie.len == 0) return error.AuthFailed;

    var hex_buf: [512]u8 = undefined;
    const digits = "0123456789abcdef";
    var hex_len: usize = 0;

    for (cookie) |b| {
        hex_buf[hex_len] = digits[b >> 4];
        hex_buf[hex_len + 1] = digits[b & 0x0f];
        hex_len += 2;
    }

    var cmd_buf: [530]u8 = undefined;
    const cmd = std.fmt.bufPrint(
        &cmd_buf,
        "AUTHENTICATE {s}\r\n",
        .{hex_buf[0..hex_len]},
    ) catch return error.AuthFailed;

    sendCommand(io, stream, cmd) catch
        return error.AuthFailed;

    var reply_buf: [4096]u8 = undefined;
    const reply = readReply(
        io,
        stream,
        &reply_buf,
    ) catch return error.AuthFailed;

    if (!std.mem.startsWith(u8, reply, "250"))
        return error.AuthFailed;
}

fn sendCommand(
    io: std.Io,
    stream: Stream,
    cmd: []const u8,
) !void {
    var write_buffer: [0]u8 = .{};
    var writer = stream.writer(io, &write_buffer);

    var offset: usize = 0;
    while (offset < cmd.len) {
        const n = writer.interface.write(cmd[offset..]) catch
            return error.CommandFailed;

        if (n == 0) return error.CommandFailed;
        offset += n;
    }
}

fn readReplyAlloc(
    io: std.Io,
    allocator: Allocator,
    stream: Stream,
) ![]u8 {
    var buf: [4096]u8 = undefined;
    const reply = try readReply(io, stream, &buf);
    return try allocator.dupe(u8, reply);
}

fn readReply(
    io: std.Io,
    stream: Stream,
    buf: []u8,
) ![]const u8 {
    var read_buffer: [0]u8 = .{};
    var reader = stream.reader(io, &read_buffer);

    var len: usize = 0;

    while (len < buf.len) {
        var parts = [_][]u8{buf[len..]};

        const n = reader.interface.readVec(&parts) catch |err| {
            if (err == error.EndOfStream) break;
            return error.InvalidResponse;
        };

        len += n;

        if (std.mem.endsWith(u8, buf[0..len], "\r\n250 OK\r\n") or
            std.mem.endsWith(u8, buf[0..len], "250 OK\r\n"))
        {
            break;
        }
    }

    if (len == 0) return error.InvalidResponse;

    return buf[0..len];
}

/// Extract the `PrivateKey=<blob>` line from an ADD_ONION reply. Present for
/// freshly generated services (NEW:), absent when re-adding with an existing
/// key (verified live). Returns null when absent, so callers can treat it as
/// optional; the blob is `ED25519-V3:<base64>` and feeds back into
/// `Options.existing_key` for a stable onion address across restarts.
pub fn parsePrivateKey(
    allocator: std.mem.Allocator,
    reply: []const u8,
) error{ OutOfMemory, InvalidResponse }!?[]const u8 {
    var lines = std.mem.tokenizeAny(u8, reply, "\r\n");
    while (lines.next()) |line| {
        const prefix = "250-PrivateKey=";
        if (line.len >= prefix.len and std.mem.eql(u8, line[0..prefix.len], prefix)) {
            const blob = line[prefix.len..];
            if (blob.len == 0) return error.InvalidResponse;
            const duped = try allocator.dupe(u8, blob);
            return duped;
        }
    }
    return null;
}

/// Extract ServiceID from a multi-line `ADD_ONION` reply.
pub fn parseServiceId(allocator: Allocator, reply: []const u8) Error![]u8 {
    var lines = std.mem.tokenizeAny(u8, reply, "\r\n");
    while (lines.next()) |line| {
        const prefix = "250-ServiceID=";
        if (std.mem.startsWith(u8, line, prefix)) {
            const id = line[prefix.len..];
            if (!isValidServiceId(id)) return error.InvalidResponse;
            return try allocator.dupe(u8, id);
        }
    }
    return error.InvalidResponse;
}

/// Tor v3 hidden-service service id: 56-char base32 (same alphabet as onion label).
fn isValidServiceId(id: []const u8) bool {
    if (id.len != 56) return false;
    for (id) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= '2' and c <= '7');
        if (!ok) return false;
    }
    return true;
}

fn isLoopbackControlHost(host: []const u8) bool {
    if (std.mem.eql(u8, host, "localhost")) return true;
    if (std.mem.eql(u8, host, "::1")) return true;

    var parts = std.mem.splitScalar(u8, host, '.');
    var octets: [4]u8 = undefined;
    var i: usize = 0;

    while (parts.next()) |part| {
        if (i >= 4 or part.len == 0) return false;

        octets[i] = std.fmt.parseUnsigned(
            u8,
            part,
            10,
        ) catch return false;

        i += 1;
    }

    return i == 4 and octets[0] == 127;
}

fn isValidV3OnionHost(host: []const u8) bool {
    return @import("peer_announce.zig").isValidV3OnionHost(host);
}

test "parseServiceId" {
    const allocator = std.testing.allocator;
    var label: [56]u8 = undefined;
    @memset(&label, 'a');
    var reply_buf: [128]u8 = undefined;
    const reply = try std.fmt.bufPrint(&reply_buf, "250-ServiceID={s}\r\n250 OK\r\n", .{&label});
    const id = try parseServiceId(allocator, reply);
    defer allocator.free(id);
    try std.testing.expectEqual(@as(usize, 56), id.len);
    try std.testing.expectEqualStrings(&label, id);
}

test "parsePrivateKey: extracts blob from NEW reply, null for existing-key re-add" {
    const testing = std.testing;
    const a = testing.allocator;
    const new_reply = "250-ServiceID=3vakoxw5z363cj4q.onion\r\n250-PrivateKey=ED25519-V3:...Qm9sbG94...\r\n250 OK\r\n";
    const pk = try parsePrivateKey(a, new_reply);
    defer if (pk) |k| a.free(k);
    try testing.expect(pk != null);
    try testing.expectEqualStrings("ED25519-V3:...Qm9sbG94...", pk.?);

    // Re-add reply carries no PrivateKey line.
    const readd = try parsePrivateKey(a, "250-ServiceID=3vakoxw5z363cj4q.onion\r\n250 OK\r\n");
    try testing.expectEqual(@as(?[]const u8, null), readd);
}
