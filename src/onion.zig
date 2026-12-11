//! Onion address validation and the discovery record (spec §3/§4).
//!
//! The discovery record maps a torrent descriptor hash to live seed onion
//! endpoints. Changing a seed does not change model identity: the descriptor
//! hash is the identity, the onion list is routing metadata. Endpoints are
//! filtered by v3 onion validity *before* dialing (spec §4).
const std = @import("std");
const Allocator = std.mem.Allocator;

/// Tor v3 onion address: 56-char base32 body (same alphabet as
/// tor_control.isValidServiceId: a-z2-7) plus the ".onion" suffix — 62 chars.
pub const v3_body_len: usize = 56;
pub const v3_addr_len: usize = 62; // 56 + ".onion"
pub const onion_suffix: []const u8 = ".onion";

/// True if `body` is a valid v3 service id (56-char lowercase base32).
pub fn isValidV3ServiceId(body: []const u8) bool {
    if (body.len != v3_body_len) return false;
    for (body) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= '2' and c <= '7');
        if (!ok) return false;
    }
    return true;
}

/// True if `host` is a valid v3 onion hostname ("xxxx....onion"), with or
/// without a ":port" suffix. Used to filter rendezvous results before dialing.
pub fn isValidV3Endpoint(host: []const u8) bool {
    var h = host;
    if (std.mem.indexOfScalar(u8, h, ':')) |colon| {
        // Optional port suffix; digits only, 1..65535.
        const port = h[colon + 1 ..];
        h = h[0..colon];
        if (port.len == 0 or port.len > 5) return false;
        for (port) |c| {
            if (c < '0' or c > '9') return false;
        }
        const p = std.fmt.parseInt(u32, port, 10) catch return false;
        if (p == 0 or p > 65535) return false;
    }
    if (h.len != v3_addr_len) return false;
    if (!std.mem.endsWith(u8, h, onion_suffix)) return false;
    return isValidV3ServiceId(h[0 .. h.len - onion_suffix.len]);
}

/// Split an endpoint into (onion_host, port_or_null) for dialing. Input must
/// already pass isValidV3Endpoint. Caller owns the returned host.
pub fn splitEndpoint(allocator: Allocator, endpoint: []const u8) !struct { host: []u8, port: ?u16 } {
    if (!isValidV3Endpoint(endpoint)) return error.InvalidOnionEndpoint;
    if (std.mem.indexOfScalar(u8, endpoint, ':')) |colon| {
        const port = std.fmt.parseInt(u16, endpoint[colon + 1 ..], 10) catch unreachable; // validated above
        const host = try allocator.dupe(u8, endpoint[0..colon]);
        return .{ .host = host, .port = port };
    }
    const host = try allocator.dupe(u8, endpoint);
    return .{ .host = host, .port = null };
}

/// Discovery record: descriptor hash → live seed onion endpoints (spec §3).
/// Separate from the release manifest on purpose: rotating seeds must not
/// change model identity.
pub const DiscoveryRecord = struct {
    /// SHA-256 of the canonical torrent descriptor bytes.
    descriptor_hash: [32]u8,
    /// Validated v3 onion endpoints (host or host:port). May be empty while
    /// no seed is live; that is a routing state, not an identity change.
    seed_onions: [][]const u8,

    /// All endpoints pass v3 validation and there are no duplicates.
    pub fn validate(self: DiscoveryRecord) error{InvalidEndpoint, DuplicateEndpoint}!void {
        for (self.seed_onions, 0..) |a, i| {
            if (!isValidV3Endpoint(a)) return error.InvalidEndpoint;
            for (self.seed_onions[i + 1 ..]) |b| {
                if (std.mem.eql(u8, a, b)) return error.DuplicateEndpoint;
            }
        }
    }

    pub fn deinit(self: DiscoveryRecord, allocator: Allocator) void {
        for (self.seed_onions) |onion| allocator.free(onion);
        allocator.free(self.seed_onions);
    }
};

// ===========================================================================
// Tests
// ===========================================================================

const body56 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"; // 56 chars, valid alphabet

test "onion: body56 fixture is exactly 56 valid chars" {
    try std.testing.expectEqual(@as(usize, 56), body56.len);
    try std.testing.expect(isValidV3ServiceId(body56));
}

test "onion: valid v3 endpoint, bare and with port" {
    var buf: [80]u8 = undefined;
    const host = std.fmt.bufPrint(&buf, "{s}.onion", .{body56}) catch unreachable;
    try std.testing.expect(isValidV3Endpoint(host));
    const with_port = std.fmt.bufPrint(&buf, "{s}.onion:80", .{body56}) catch unreachable;
    try std.testing.expect(isValidV3Endpoint(with_port));
}

test "onion: rejects wrong alphabet, length, suffix" {
    const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567abcdefghijklmnopqrstuvwx";
    try std.testing.expect(!isValidV3ServiceId(upper));
    try std.testing.expect(!isValidV3ServiceId(body56[0..55])); // 55 chars
    const zero_digit = "abcdefghijklmnopqrstuvwxyz234567abcdefg0pqrvwx"; // contains '0'
    try std.testing.expect(!isValidV3ServiceId(zero_digit));
    var buf: [80]u8 = undefined;
    const no_suffix = std.fmt.bufPrint(&buf, "{s}", .{body56}) catch unreachable;
    try std.testing.expect(!isValidV3Endpoint(no_suffix));
    const wrong_suffix = std.fmt.bufPrint(&buf, "{s}.onet", .{body56}) catch unreachable;
    try std.testing.expect(!isValidV3Endpoint(wrong_suffix));
}

test "onion: rejects bad port suffix" {
    var buf: [80]u8 = undefined;
    var buf2: [80]u8 = undefined; // separate dest: base aliases buf, and Zig's buffered writer panics on aliased memcpy
    const base = std.fmt.bufPrint(&buf, "{s}.onion", .{body56}) catch unreachable;
    try std.testing.expect(!isValidV3Endpoint(std.fmt.bufPrint(&buf2, "{s}:0", .{base}) catch unreachable));
    try std.testing.expect(!isValidV3Endpoint(std.fmt.bufPrint(&buf2, "{s}:99999", .{base}) catch unreachable));
    try std.testing.expect(!isValidV3Endpoint(std.fmt.bufPrint(&buf2, "{s}:http", .{base}) catch unreachable));
}

test "onion: splitEndpoint round trip" {
    var buf: [80]u8 = undefined;
    const ep = std.fmt.bufPrint(&buf, "{s}.onion:80", .{body56}) catch unreachable;
    const sp = try splitEndpoint(std.testing.allocator, ep);
    defer std.testing.allocator.free(sp.host);
    try std.testing.expectEqual(@as(?u16, 80), sp.port);
    try std.testing.expectEqualStrings(ep[0..62], sp.host);
}

test "onion: DiscoveryRecord rejects invalid + duplicate endpoints" {
    var buf: [80]u8 = undefined;
    const good = try std.testing.allocator.dupe(u8, std.fmt.bufPrint(&buf, "{s}.onion", .{body56}) catch unreachable);
    defer std.testing.allocator.free(good);
    var bad_endpoints = [_][]const u8{ good, "1.2.3.4:80" }; // clearnet IP — must be rejected
    var dup_endpoints = [_][]const u8{ good, good };
    var ok_endpoints = [_][]const u8{good};
    var rec = DiscoveryRecord{
        .descriptor_hash = [_]u8{0xAB} ** 32,
        .seed_onions = &bad_endpoints,
    };
    try std.testing.expectError(error.InvalidEndpoint, rec.validate());
    rec.seed_onions = &dup_endpoints;
    try std.testing.expectError(error.DuplicateEndpoint, rec.validate());
    rec.seed_onions = &ok_endpoints;
    try rec.validate();
}