const std = @import("std");
const badges = @import("badges.zig");
const secp = @import("secp.zig");

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var r = badges.ReplayRecord{
        .version = badges.REPLAY_VERSION,
        .verifier_key = [_]u8{0xCC} ** 32,
        .job_id = [_]u8{0x11} ** 32,
        .profile_digest = [_]u8{0x33} ** 32,
        .model_digest = [_]u8{0x44} ** 32,
        .output_digest = [_]u8{0x55} ** 32,
        .output_length = 1234,
        .backend_token = "tfq-gfx1151",
        .comparison_contract = badges.CONTRACT_DETERMINISTIC,
        .status_token = "ok",
        .replayed_at = 1_800_000_000,
        .signature = [_]u8{0} ** 64,
    };
    const sk: secp.SecretKey = [_]u8{0xAB} ** 32;
    r.signature = try badges.signReplay(r, a, sk);

    const wire = try badges.canonicalBytes(a, r);
    const back = try badges.decodeReplay(a, wire);

    const d1 = try badges.signingDigest(a, r);
    const d2 = try badges.signingDigest(a, back);
    std.debug.print("digest match: {}\n", .{std.mem.eql(u8, &d1, &d2)});
    if (!std.mem.eql(u8, &d1, &d2)) {
        // find first diff of the signing bodies by re-encoding via canonical trick:
        std.debug.print("d1={x}\nd2={x}\n", .{ d1, d2 });
    }
    std.debug.print("verify: {}\n", .{try badges.verifyReplaySignature(back, a)});
}
