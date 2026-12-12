//! Onion address validation and the discovery record (spec §3/§4).
//!
//! The discovery record maps a torrent descriptor hash to live seed onion
//! endpoints. Changing a seed does not change model identity: the descriptor
//! hash is the identity, the onion list is routing metadata. Endpoints are
//! filtered by v3 onion validity *before* dialing (spec §4).
const std = @import("std");
const Allocator = std.mem.Allocator;
const bencode = @import("bencode.zig");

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
    pub fn validate(self: DiscoveryRecord) error{ InvalidEndpoint, DuplicateEndpoint }!void {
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
// Discovery record wire format (mirror routing)
// ===========================================================================
//
// The discovery record is the mirror's routing metadata: descriptor hash ->
// live seed onion endpoints. It is deliberately UNSIGNED routing state — the
// trust anchor is the mirror's signed snapshot/manifest; a record only earns
// seeds once the mirror serving it is verified. Format:
//
//   "carl/discovery/v1\n" + bencode dict with exactly the sorted keys
//   `descriptor_hash` (32 raw bytes) and `seed_onions` (list of endpoints).
//
// Decoding is strict: exact domain tag, exact key set in canonical order,
// 32-byte hash, and every endpoint passes v3 validation before use.

pub const discovery_domain: []const u8 = "carl/discovery/v1";

pub const DiscoveryWireError = error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    OutOfMemory,
};

/// Encode a discovery record into the mirror wire format. The record is
/// validated first: invalid or duplicate endpoints never reach the wire.
pub fn encodeDiscovery(r: DiscoveryRecord, allocator: Allocator) DiscoveryWireError![]u8 {
    r.validate() catch return error.BadField;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, discovery_domain);
    try out.append(allocator, '\n');
    var onions: std.ArrayList(bencode.Value) = .empty;
    defer onions.deinit(allocator);
    for (r.seed_onions) |ep| try onions.append(allocator, .{ .string = ep });
    const onion_slice = try onions.toOwnedSlice(allocator);
    defer allocator.free(onion_slice); // bencode.encode copies; it does not take ownership
    const entries = [_]bencode.Value.DictEntry{
        .{ .key = "descriptor_hash", .value = .{ .string = &r.descriptor_hash } },
        .{ .key = "seed_onions", .value = .{ .list = onion_slice } },
    };
    const enc = try bencode.encode(allocator, .{ .dict = &entries });
    defer allocator.free(enc);
    try out.appendSlice(allocator, enc);
    return out.toOwnedSlice(allocator);
}

/// Decode and strictly validate a discovery record wire. Ownership of all
/// returned slices transfers to the caller (via `DiscoveryRecord.deinit`).
pub fn decodeDiscovery(allocator: Allocator, bytes: []const u8) DiscoveryWireError!DiscoveryRecord {
    if (bytes.len < discovery_domain.len + 1) return error.BadDomainTag;
    if (!std.mem.eql(u8, bytes[0..discovery_domain.len], discovery_domain)) return error.BadDomainTag;
    if (bytes[discovery_domain.len] != '\n') return error.BadDomainTag;
    var v = bencode.decode(allocator, bytes[discovery_domain.len + 1 ..]) catch return error.BadStructure;
    defer v.deinit(allocator);
    const entries = switch (v) {
        .dict => |e| e,
        else => return error.BadStructure,
    };
    if (entries.len != 2) return error.BadStructure;
    if (!std.mem.eql(u8, entries[0].key, "descriptor_hash")) return error.BadKeyOrder;
    if (!std.mem.eql(u8, entries[1].key, "seed_onions")) return error.BadKeyOrder;
    const hash = switch (entries[0].value) {
        .string => |s| s,
        else => return error.BadField,
    };
    if (hash.len != 32) return error.BadField;
    const onion_list = switch (entries[1].value) {
        .list => |l| l,
        else => return error.BadField,
    };
    var rec = DiscoveryRecord{
        .descriptor_hash = undefined,
        .seed_onions = try allocator.alloc([]const u8, onion_list.len),
    };
    errdefer {
        for (rec.seed_onions) |ep| allocator.free(ep);
        allocator.free(rec.seed_onions);
    }
    @memcpy(&rec.descriptor_hash, hash);
    for (onion_list, 0..) |item, i| {
        const ep = switch (item) {
            .string => |s| s,
            else => return error.BadField,
        };
        rec.seed_onions[i] = try allocator.dupe(u8, ep);
    }
    rec.validate() catch return error.BadField;
    return rec;
}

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

test "onion: discovery record wire round trip" {
    const a = std.testing.allocator;
    var buf: [80]u8 = undefined;
    const ep = std.fmt.bufPrint(&buf, "{s}.onion", .{body56}) catch unreachable;
    const ep2 = try a.dupe(u8, std.fmt.bufPrint(&buf, "{s}.onion:8080", .{body56}) catch unreachable);
    defer a.free(ep2);
    var onions = [_][]const u8{ ep, ep2 };
    var rec = DiscoveryRecord{
        .descriptor_hash = [_]u8{0x42} ** 32,
        .seed_onions = &onions,
    };
    const wire = try encodeDiscovery(rec, a);
    defer a.free(wire);
    try std.testing.expect(wire.len > discovery_domain.len);
    try std.testing.expectEqualStrings(discovery_domain, wire[0..discovery_domain.len]);
    const back = try decodeDiscovery(a, wire);
    defer back.deinit(a);
    try std.testing.expectEqualSlices(u8, &rec.descriptor_hash, &back.descriptor_hash);
    try std.testing.expectEqual(onions.len, back.seed_onions.len);
    try std.testing.expectEqualStrings(ep, back.seed_onions[0]);
    try std.testing.expectEqualStrings(ep2, back.seed_onions[1]);
}

test "onion: discovery record wire rejects malformed input" {
    const a = std.testing.allocator;
    // Bad domain tag.
    try std.testing.expectError(error.BadDomainTag, decodeDiscovery(a, "carl/discovery/v2\nd9:zzzzzzzzz"));
    // Empty seed_onions is legal routing state.
    const empty = try encodeDiscovery(.{ .descriptor_hash = [_]u8{7} ** 32, .seed_onions = &.{} }, a);
    defer a.free(empty);
    const rec = try decodeDiscovery(a, empty);
    defer rec.deinit(a);
    try std.testing.expectEqual(@as(usize, 0), rec.seed_onions.len);
    // Hand-built wire with a clearnet endpoint must be rejected (spec §4).
    const bad_entries = [_]bencode.Value.DictEntry{
        .{ .key = "descriptor_hash", .value = .{ .string = &[_]u8{1} ** 32 } },
        .{ .key = "seed_onions", .value = .{ .list = &[_]bencode.Value{.{ .string = "1.2.3.4:80" }} } },
    };
    var bad_wire: std.ArrayList(u8) = .empty;
    defer bad_wire.deinit(a);
    try bad_wire.appendSlice(a, discovery_domain);
    try bad_wire.append(a, '\n');
    const bad_enc = try bencode.encode(a, .{ .dict = &bad_entries });
    defer a.free(bad_enc);
    try bad_wire.appendSlice(a, bad_enc);
    try std.testing.expectError(error.BadField, decodeDiscovery(a, bad_wire.items));
    // Key order matters: seed_onions first must be rejected.
    const swapped = [_]bencode.Value.DictEntry{
        .{ .key = "seed_onions", .value = .{ .list = &.{} } },
        .{ .key = "descriptor_hash", .value = .{ .string = &[_]u8{1} ** 32 } },
    };
    var swap_wire: std.ArrayList(u8) = .empty;
    defer swap_wire.deinit(a);
    try swap_wire.appendSlice(a, discovery_domain);
    try swap_wire.append(a, '\n');
    const swap_enc = try bencode.encode(a, .{ .dict = &swapped });
    defer a.free(swap_enc);
    try swap_wire.appendSlice(a, swap_enc);
    try std.testing.expectError(error.BadKeyOrder, decodeDiscovery(a, swap_wire.items));
}
