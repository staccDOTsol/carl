//! badges.zig — the four distinct publication badges (BUILDLOG Stage 2,
//! line 46; spec §6).
//!
//! A release/worker may carry up to four badges, each earned by INDEPENDENT
//! evidence and reported on its own line:
//!
//!   1. catalog-anchored  — an anchor record + inclusion proof classify as
//!                          `confirmed` (anchor.classify/admissible). The
//!                          evidence line carries network, block ref,
//!                          confirmation depth and the reorg policy applied.
//!   2. file-verified     — THIS device checked the file bytes against the
//!                          signed manifest entry (sha256 + byte length
//!                          match). A remote claim never earns it.
//!   3. worker-identity   — the worker's signed offer verifies, is unexpired,
//!                          and its worker key matches the selected key.
//!                          Identity only: NOT proof of correct execution.
//!   4. replay-verified   — an authorized verifier re-ran the same job under
//!                          the same profile/decoding policy and the output
//!                          evidence matches the worker receipt. Heterogeneous
//!                          backends that cannot satisfy the comparison
//!                          contract do NOT silently pass; worker-only
//!                          receipts, disputed and unavailable replays get
//!                          their own distinct labels.
//!
//! There is deliberately NO aggregate "all verified" state anywhere in this
//! module: `BadgeSet` has exactly four fields, `render` always emits exactly
//! four lines, and the tests pin both facts. `allEarned` exists solely for
//! the CLI exit code and is never rendered.
//!
//! Wire format for the replay record (new in this module):
//!   REPLAY_DOMAIN_TAG || "\n" || bencode dict, keys sorted, strict decode.
//!   Signing: REPLAY_SIGNING_TAG || "\n" || bencode dict WITHOUT signature,
//!   SHA-256'd, BIP-340 signed by the verifier key (self-signing, like the
//!   worker offer).

const std = @import("std");
const secp = @import("secp.zig");
const bencode = @import("bencode.zig");
const anchor = @import("anchor.zig");
const offer = @import("offer.zig");
const request = @import("request.zig");

pub const Allocator = std.mem.Allocator;

// ---------------------------------------------------------------------------
// Replay record (verifier's re-run evidence)
// ---------------------------------------------------------------------------

pub const REPLAY_VERSION: u32 = 1;
pub const REPLAY_DOMAIN_TAG: []const u8 = "carl/badge-replay/v1";
pub const REPLAY_SIGNING_TAG: []const u8 = "carl/badge-replay-sign/v1";

/// The only comparison contract that currently earns replay-verified: both
/// sides ran deterministic decoding under an identical runtime profile, so
/// byte-exact output comparison is meaningful. Anything else (e.g. sampling
/// on a different backend family) must NOT silently pass.
pub const CONTRACT_DETERMINISTIC: []const u8 = "deterministic-v1";

pub const MAX_TOKEN_LEN: usize = 64;
pub const MAX_STATUS_LEN: usize = 32;

pub const Error = error{
    BadReplay, // structural/semantic validation failure
    BadContract, // comparison contract not understood
    BadStatus, // status token not in the allowed set
};

pub const ReplayRecord = struct {
    version: u32,
    /// BIP-340 x-only verifier key (self-signing).
    verifier_key: secp.PublicKey,
    /// Binds the replay to the job (SHA-256(request_id || quote_id)).
    job_id: [32]u8,
    /// Digest of the run profile the verifier re-ran under (checkpoint +
    /// input + tokenizer + template + runtime + decoding policy bind).
    profile_digest: [32]u8,
    /// SHA-256 of the model artifact replayed.
    model_digest: [32]u8,
    /// SHA-256 of the verifier's output evidence.
    output_digest: [32]u8,
    /// Byte length of the verifier's output evidence.
    output_length: u64,
    /// Backend identifier token, e.g. "tfq-gfx1151", "llama-cpp-cuda".
    backend_token: []const u8,
    /// Comparison contract token; only CONTRACT_DETERMINISTIC can earn.
    comparison_contract: []const u8,
    /// "ok" | "disputed" | "unavailable" — verifier's own status report.
    status_token: []const u8,
    /// Unix seconds the replay ran.
    replayed_at: i64,
    signature: secp.Signature,

    pub fn deinit(self: ReplayRecord, allocator: Allocator) void {
        allocator.free(self.backend_token);
        allocator.free(self.comparison_contract);
        allocator.free(self.status_token);
    }
};

fn isZero32(x: [32]u8) bool {
    for (x) |b| {
        if (b != 0) return false;
    }
    return true;
}

fn validToken(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |c| {
        if (c < 0x20 or c >= 0x7f) return false; // printable ASCII only
    }
    return true;
}

pub fn isValidStatus(s: []const u8) bool {
    return std.mem.eql(u8, s, "ok") or
        std.mem.eql(u8, s, "disputed") or
        std.mem.eql(u8, s, "unavailable");
}

/// Structural + semantic validation. Fail closed: zero keys/digests, bad
/// tokens, absurd lengths and out-of-range times are all rejected.
pub fn validateReplay(r: ReplayRecord) Error!void {
    if (r.version != REPLAY_VERSION) return Error.BadReplay;
    if (isZero32(r.verifier_key)) return Error.BadReplay;
    if (isZero32(r.job_id)) return Error.BadReplay;
    if (isZero32(r.profile_digest)) return Error.BadReplay;
    if (isZero32(r.model_digest)) return Error.BadReplay;
    if (isZero32(r.output_digest)) return Error.BadReplay;
    if (r.output_length > std.math.maxInt(i64)) return Error.BadReplay;
    if (!validToken(r.backend_token, MAX_TOKEN_LEN)) return Error.BadReplay;
    if (!validToken(r.comparison_contract, MAX_TOKEN_LEN)) return Error.BadReplay;
    if (!validToken(r.status_token, MAX_STATUS_LEN) or !isValidStatus(r.status_token)) {
        return Error.BadStatus;
    }
    if (r.replayed_at < 0) return Error.BadReplay;
}

fn sha256(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

// Key order (sorted): backend_token, comparison_contract, job_id,
// model_digest, output_digest, output_length, profile_digest, replayed_at,
// [signature], status_token, verifier_key, version.
const REPLAY_KEYS: []const []const u8 = &.{
    "backend_token",  "comparison_contract", "job_id",
    "model_digest",   "output_digest",       "output_length",
    "profile_digest", "replayed_at",         "signature",
    "status_token",   "verifier_key",        "version",
};
const REPLAY_KEYS_NO_SIG: []const []const u8 = &.{
    "backend_token",  "comparison_contract", "job_id",
    "model_digest",   "output_digest",       "output_length",
    "profile_digest", "replayed_at",         "status_token",
    "verifier_key",   "version",
};

fn encodeBody(allocator: Allocator, r: ReplayRecord, with_sig: bool) (Error || Allocator.Error)![]u8 {
    const keys = if (with_sig) REPLAY_KEYS else REPLAY_KEYS_NO_SIG;
    const dict = try allocator.alloc(bencode.Value.DictEntry, keys.len);
    defer allocator.free(dict);
    // Keys are emitted in sorted order; signature is inserted at its sorted
    // position when present.
    var i: usize = 0;
    while (i < keys.len) : (i += 1) {
        const k = keys[i];
        dict[i] = .{
            .key = k,
            .value = switch (k[0]) {
                'b' => .{ .string = r.backend_token }, // backend_token
                'c' => .{ .string = r.comparison_contract }, // comparison_contract
                'j' => .{ .string = &r.job_id }, // job_id
                'm' => .{ .string = &r.model_digest }, // model_digest
                'o' => blk: { // output_digest / output_length
                    if (k[7] == 'd') break :blk .{ .string = &r.output_digest };
                    break :blk .{ .integer = @intCast(r.output_length) };
                },
                'p' => .{ .string = &r.profile_digest }, // profile_digest
                'r' => .{ .integer = r.replayed_at }, // replayed_at
                's' => blk: { // signature / status_token
                    if (k[1] == 'i') break :blk .{ .string = &r.signature };
                    break :blk .{ .string = r.status_token };
                },
                'v' => blk: { // verifier_key / version
                    if (k[3] == 'i') break :blk .{ .string = &r.verifier_key };
                    break :blk .{ .integer = r.version };
                },
                else => unreachable,
            },
        };
    }
    return bencode.encode(allocator, .{ .dict = dict });
}

pub fn canonicalBytes(allocator: Allocator, r: ReplayRecord) (Error || Allocator.Error)![]u8 {
    const body = try encodeBody(allocator, r, true);
    defer allocator.free(body);
    const out = try allocator.alloc(u8, REPLAY_DOMAIN_TAG.len + 1 + body.len);
    @memcpy(out[0..REPLAY_DOMAIN_TAG.len], REPLAY_DOMAIN_TAG);
    out[REPLAY_DOMAIN_TAG.len] = '\n';
    @memcpy(out[REPLAY_DOMAIN_TAG.len + 1 ..], body);
    return out;
}

fn signingBytes(allocator: Allocator, r: ReplayRecord) (Error || Allocator.Error)![]u8 {
    const body = try encodeBody(allocator, r, false);
    defer allocator.free(body);
    const out = try allocator.alloc(u8, REPLAY_SIGNING_TAG.len + 1 + body.len);
    @memcpy(out[0..REPLAY_SIGNING_TAG.len], REPLAY_SIGNING_TAG);
    out[REPLAY_SIGNING_TAG.len] = '\n';
    @memcpy(out[REPLAY_SIGNING_TAG.len + 1 ..], body);
    return out;
}

pub fn signingDigest(allocator: Allocator, r: ReplayRecord) (Error || Allocator.Error)![32]u8 {
    const bytes = try signingBytes(allocator, r);
    defer allocator.free(bytes);
    return sha256(bytes);
}

pub fn signReplay(r: ReplayRecord, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const d = try signingDigest(allocator, r);
    return secp.sign(sk, d, null);
}

pub fn verifyReplaySignature(r: ReplayRecord, allocator: Allocator) !bool {
    const d = try signingDigest(allocator, r);
    return secp.verify(r.signature, &d, r.verifier_key);
}

pub const DecodeError = bencode.DecodeError || Error || error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
};

fn str32(v: bencode.Value) ?[32]u8 {
    return switch (v) {
        .string => |s| if (s.len == 32) s[0..32].* else null,
        else => null,
    };
}

fn strField(v: bencode.Value) ?[]const u8 {
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn intField(v: bencode.Value) ?i64 {
    return switch (v) {
        .integer => |n| n,
        else => null,
    };
}

/// Decode a replay record from canonical wire bytes. Strict: domain tag,
/// exact key set in sorted order, field types/lengths, structural
/// validation. Caller owns the record (strings).
pub fn decodeReplay(allocator: Allocator, bytes: []const u8) DecodeError!ReplayRecord {
    if (bytes.len < REPLAY_DOMAIN_TAG.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, REPLAY_DOMAIN_TAG)) return error.BadDomainTag;
    if (bytes[REPLAY_DOMAIN_TAG.len] != '\n') return error.BadDomainTag;

    var v = try bencode.decode(allocator, bytes[REPLAY_DOMAIN_TAG.len + 1 ..]);
    defer v.deinit(allocator);
    const dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };
    if (dict.len != REPLAY_KEYS.len) return error.BadKeyOrder;
    for (dict, 0..) |e, i| {
        if (!std.mem.eql(u8, e.key, REPLAY_KEYS[i])) return error.BadKeyOrder;
    }

    const backend = strField(dict[0].value) orelse return error.BadField;
    const contract = strField(dict[1].value) orelse return error.BadField;
    const job_id = str32(dict[2].value) orelse return error.BadField;
    const model_digest = str32(dict[3].value) orelse return error.BadField;
    const output_digest = str32(dict[4].value) orelse return error.BadField;
    const output_length = intField(dict[5].value) orelse return error.BadField;
    if (output_length < 0 or output_length > std.math.maxInt(i64)) return error.BadField;
    const profile_digest = str32(dict[6].value) orelse return error.BadField;
    const replayed_at = intField(dict[7].value) orelse return error.BadField;
    const sig_v = dict[8].value;
    const sig = switch (sig_v) {
        .string => |s| if (s.len == 64) s else return error.BadField,
        else => return error.BadField,
    };
    const status = strField(dict[9].value) orelse return error.BadField;
    const verifier_key = str32(dict[10].value) orelse return error.BadField;
    const version = intField(dict[11].value) orelse return error.BadField;
    if (version < 0 or version > std.math.maxInt(u32)) return error.BadField;

    var r = ReplayRecord{
        .version = @intCast(version),
        .verifier_key = verifier_key,
        .job_id = job_id,
        .profile_digest = profile_digest,
        .model_digest = model_digest,
        .output_digest = output_digest,
        .output_length = @intCast(output_length),
        .backend_token = try allocator.dupe(u8, backend),
        .comparison_contract = try allocator.dupe(u8, contract),
        .status_token = try allocator.dupe(u8, status),
        .replayed_at = replayed_at,
        .signature = undefined,
    };
    errdefer r.deinit(allocator);
    @memcpy(&r.signature, sig);

    try validateReplay(r);
    return r;
}

// ---------------------------------------------------------------------------
// Badge states (each badge has its OWN state vocabulary — no shared "ok")
// ---------------------------------------------------------------------------

pub const CatalogBadge = enum {
    earned,
    pending,
    reorged,
    stale,
    invalid_record,
    invalid_proof,
    leaf_not_included,
    no_evidence,

    pub fn token(self: CatalogBadge) []const u8 {
        return switch (self) {
            .earned => "earned",
            .pending => "pending",
            .reorged => "reorged",
            .stale => "stale",
            .invalid_record => "invalid_record",
            .invalid_proof => "invalid_proof",
            .leaf_not_included => "leaf_not_included",
            .no_evidence => "no_evidence",
        };
    }
};

pub const FileBadge = enum {
    earned,
    digest_mismatch,
    length_mismatch,
    no_evidence,

    pub fn token(self: FileBadge) []const u8 {
        return switch (self) {
            .earned => "earned",
            .digest_mismatch => "digest_mismatch",
            .length_mismatch => "length_mismatch",
            .no_evidence => "no_evidence",
        };
    }
};

pub const WorkerBadge = enum {
    earned,
    bad_signature,
    expired,
    key_mismatch,
    invalid_offer,
    no_offer,

    pub fn token(self: WorkerBadge) []const u8 {
        return switch (self) {
            .earned => "earned",
            .bad_signature => "bad_signature",
            .expired => "expired",
            .key_mismatch => "key_mismatch",
            .invalid_offer => "invalid_offer",
            .no_offer => "no_offer",
        };
    }
};

pub const ReplayBadge = enum {
    earned,
    /// A worker receipt exists but no verifier replay was produced.
    worker_only,
    /// Replay record present but structurally invalid / bad signature.
    invalid_record,
    /// Verifier reported the replay as disputed.
    disputed,
    /// Verifier reported the replay as unavailable.
    unavailable,
    /// Backend pair cannot satisfy any known comparison contract.
    heterogeneous_backend,
    /// No valid grant authorizing this verifier for this job.
    unauthorized,
    /// Replay exists but no worker receipt to compare against.
    missing_receipt,
    /// Replay job binding differs from the receipt's job.
    job_mismatch,
    /// Output evidence differs from the receipt's.
    output_mismatch,
    no_evidence,

    pub fn token(self: ReplayBadge) []const u8 {
        return switch (self) {
            .earned => "earned",
            .worker_only => "worker_only",
            .invalid_record => "invalid_record",
            .disputed => "disputed",
            .unavailable => "unavailable",
            .heterogeneous_backend => "heterogeneous_backend",
            .unauthorized => "unauthorized",
            .missing_receipt => "missing_receipt",
            .job_mismatch => "job_mismatch",
            .output_mismatch => "output_mismatch",
            .no_evidence => "no_evidence",
        };
    }
};

// ---------------------------------------------------------------------------
// Evaluation (pure; the CLI supplies decoded records + verified flags)
// ---------------------------------------------------------------------------

/// catalog-anchored: earned ONLY when anchor classification is `confirmed`
/// (the sole admissible state). Everything else keeps its distinct label.
pub fn evalCatalog(state: anchor.State, have_evidence: bool) CatalogBadge {
    if (!have_evidence) return .no_evidence;
    return switch (state) {
        .confirmed => .earned,
        .pending => .pending,
        .reorged => .reorged,
        .stale => .stale,
        .invalid_record => .invalid_record,
        .invalid_proof => .invalid_proof,
        .leaf_not_included => .leaf_not_included,
    };
}

/// file-verified: THIS device hashed the file and both digest and length
/// match the manifest entry. Digest checked first (it subsumes content).
pub fn evalFile(
    expected_sha: [32]u8,
    expected_len: u64,
    actual_sha: [32]u8,
    actual_len: u64,
    have_evidence: bool,
) FileBadge {
    if (!have_evidence) return .no_evidence;
    if (!std.mem.eql(u8, &expected_sha, &actual_sha)) return .digest_mismatch;
    if (expected_len != actual_len) return .length_mismatch;
    return .earned;
}

/// worker-identity: signed offer verifies, is unexpired, and matches the
/// selected worker key. Identity evidence only.
pub fn evalWorker(
    sig_ok: bool,
    expired: bool,
    key_matches: bool,
    offer_valid: bool,
    have_offer: bool,
) WorkerBadge {
    if (!have_offer) return .no_offer;
    if (!offer_valid) return .invalid_offer;
    if (!sig_ok) return .bad_signature;
    if (expired) return .expired;
    if (!key_matches) return .key_mismatch;
    return .earned;
}

/// replay-verified: fail-closed ordering. Every failure mode keeps its own
/// label — mismatches never silently pass, and worker-only receipts,
/// disputed and unavailable replays are labeled distinctly.
///
/// `grant` must be null unless its signature already verified (the CLI
/// guarantees that); `receipt_sig_ok` is the caller's verified flag.
pub fn evalReplay(
    rec: ?ReplayRecord,
    rec_sig_ok: bool,
    receipt: ?request.Receipt,
    receipt_sig_ok: bool,
    grant: ?request.Grant,
    now: i64,
) ReplayBadge {
    const r = rec orelse {
        // No replay record at all.
        return if (receipt != null) .worker_only else .no_evidence;
    };

    validateReplay(r) catch return .invalid_record;
    if (!rec_sig_ok) return .invalid_record;

    if (std.mem.eql(u8, r.status_token, "disputed")) return .disputed;
    if (std.mem.eql(u8, r.status_token, "unavailable")) return .unavailable;

    if (!std.mem.eql(u8, r.comparison_contract, CONTRACT_DETERMINISTIC)) {
        return .heterogeneous_backend;
    }

    const g = grant orelse return .unauthorized;
    request.grantAuthorizes(g, r.verifier_key, r.job_id, now) catch return .unauthorized;

    const rcpt = receipt orelse return .missing_receipt;
    if (!receipt_sig_ok) return .invalid_record;
    if (!std.mem.eql(u8, &rcpt.job_id, &r.job_id)) return .job_mismatch;
    if (!std.mem.eql(u8, &rcpt.output_digest, &r.output_digest)) return .output_mismatch;
    if (rcpt.output_length != r.output_length) return .output_mismatch;
    return .earned;
}

// ---------------------------------------------------------------------------
// BadgeSet + rendering (four lines, always; no aggregate)
// ---------------------------------------------------------------------------

pub const BadgeSet = struct {
    catalog: CatalogBadge,
    file: FileBadge,
    worker: WorkerBadge,
    replay: ReplayBadge,
};

/// Per-badge evidence detail rendered in parentheses after the state token.
/// Optional; the CLI fills these from real evidence.
pub const Details = struct {
    catalog: ?[]const u8 = null,
    file: ?[]const u8 = null,
    worker: ?[]const u8 = null,
    replay: ?[]const u8 = null,
};

/// Render the four badges as four distinct lines. Caller owns the result.
/// ALWAYS exactly four lines — an all-earned set is four "earned" lines,
/// never a collapsed aggregate.
pub fn render(allocator: Allocator, set: BadgeSet, details: Details) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try appendBadge(&out, allocator, "catalog-anchored", set.catalog.token(), details.catalog);
    try appendBadge(&out, allocator, "file-verified", set.file.token(), details.file);
    try appendBadge(&out, allocator, "worker-identity", set.worker.token(), details.worker);
    try appendBadge(&out, allocator, "replay-verified", set.replay.token(), details.replay);
    return out.toOwnedSlice(allocator);
}

fn appendBadge(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    label: []const u8,
    state: []const u8,
    detail: ?[]const u8,
) !void {
    try out.appendSlice(allocator, label);
    try out.append(allocator, ':');
    try out.append(allocator, ' ');
    try out.appendSlice(allocator, state);
    if (detail) |d| {
        try out.appendSlice(allocator, " (");
        try out.appendSlice(allocator, d);
        try out.append(allocator, ')');
    }
    try out.append(allocator, '\n');
}

/// CLI exit-code helper ONLY (0 when every badge earned, else 3). Never
/// rendered, never exported to UI copy — the badges stay four independent
/// facts.
pub fn allEarned(set: BadgeSet) bool {
    return set.catalog == .earned and set.file == .earned and
        set.worker == .earned and set.replay == .earned;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn testReplay(over: struct {
    output_digest: ?[32]u8 = null,
    output_length: ?u64 = null,
    contract: []const u8 = CONTRACT_DETERMINISTIC,
    status: []const u8 = "ok",
    job_id: ?[32]u8 = null,
}) ReplayRecord {
    return .{
        .version = REPLAY_VERSION,
        .verifier_key = [_]u8{0xCC} ** 32,
        .job_id = over.job_id orelse [_]u8{0x11} ** 32,
        .profile_digest = [_]u8{0x33} ** 32,
        .model_digest = [_]u8{0x44} ** 32,
        .output_digest = over.output_digest orelse [_]u8{0x55} ** 32,
        .output_length = over.output_length orelse 1234,
        .backend_token = "tfq-gfx1151",
        .comparison_contract = over.contract,
        .status_token = over.status,
        .replayed_at = 1_800_000_000,
        .signature = [_]u8{0} ** 64,
    };
}

test "replay record: sign / encode / decode / verify roundtrip" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var r = testReplay(.{});
    const sk: secp.SecretKey = [_]u8{0xAB} ** 32;
    r.verifier_key = try secp.publicKeyFromSecret(sk); // verifier signs its own record
    r.signature = try signReplay(r, a, sk);
    try validateReplay(r);

    const wire = try canonicalBytes(a, r);
    defer a.free(wire);
    const back = try decodeReplay(a, wire);
    defer back.deinit(a);

    try testing.expectEqual(r.version, back.version);
    try testing.expectEqual(r.verifier_key, back.verifier_key);
    try testing.expectEqual(r.job_id, back.job_id);
    try testing.expectEqual(r.output_digest, back.output_digest);
    try testing.expectEqual(r.output_length, back.output_length);
    try testing.expectEqualStrings(r.backend_token, back.backend_token);
    try testing.expectEqualStrings(r.comparison_contract, back.comparison_contract);
    try testing.expectEqualStrings(r.status_token, back.status_token);
    try testing.expectEqual(r.replayed_at, back.replayed_at);
    try testing.expectEqual(r.signature, back.signature);
    try testing.expectEqual(r.model_digest, back.model_digest);
    try testing.expectEqual(r.profile_digest, back.profile_digest);
    try testing.expect(try verifyReplaySignature(back, a));
}

test "replay record: tampered signature fails verification" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var r = testReplay(.{});
    const sk: secp.SecretKey = [_]u8{0xAB} ** 32;
    r.verifier_key = try secp.publicKeyFromSecret(sk);
    r.signature = try signReplay(r, a, sk);
    r.output_digest[0] ^= 0xff; // tamper AFTER signing
    try testing.expect(!try verifyReplaySignature(r, a));
}

test "replay record: decode rejects bad key order and bad domain" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var r = testReplay(.{});
    const sk: secp.SecretKey = [_]u8{0xAB} ** 32;
    r.signature = try signReplay(r, a, sk);
    const wire = try canonicalBytes(a, r);
    defer a.free(wire);

    // Wrong domain tag.
    var bad_tag = try a.dupe(u8, wire);
    @memcpy(bad_tag[0..REPLAY_DOMAIN_TAG.len], "carl/badge-replay/v2");
    try testing.expectError(error.BadDomainTag, decodeReplay(a, bad_tag));

    // Key-order swap inside the bencode body: rebuild with two keys swapped.
    var v = try bencode.decode(a, wire[REPLAY_DOMAIN_TAG.len + 1 ..]);
    defer v.deinit(a);
    const dict = v.dict;
    var swapped = try a.dupe(bencode.Value.DictEntry, dict);
    std.mem.swap(bencode.Value.DictEntry, &swapped[0], &swapped[1]);
    const swapped_body = try bencode.encode(a, .{ .dict = swapped });
    defer a.free(swapped_body);
    const swapped_wire = try std.fmt.allocPrint(a, "{s}\n{s}", .{ REPLAY_DOMAIN_TAG, swapped_body });
    defer a.free(swapped_wire);
    try testing.expectError(error.BadKeyOrder, decodeReplay(a, swapped_wire));
}

test "replay record: validate fail-closed" {
    var r = testReplay(.{});
    try validateReplay(r);

    r.job_id = [_]u8{0} ** 32;
    try testing.expectError(Error.BadReplay, validateReplay(r));
    r = testReplay(.{});

    r.backend_token = "";
    try testing.expectError(Error.BadReplay, validateReplay(r));
    r = testReplay(.{});

    r.status_token = "maybe";
    try testing.expectError(Error.BadStatus, validateReplay(r));
    r = testReplay(.{});

    r.version = 2;
    try testing.expectError(Error.BadReplay, validateReplay(r));
}

fn goodReceipt(job_id: [32]u8, output_digest: [32]u8, output_length: u64) request.Receipt {
    return .{
        .version = request.RECEIPT_VERSION,
        .worker_key = [_]u8{0x77} ** 32,
        .job_id = job_id,
        .output_digest = output_digest,
        .output_length = output_length,
        .completed_at = 1_799_000_000,
        .signature = [_]u8{0} ** 64,
    };
}

fn goodGrant(verifier_key: secp.PublicKey, job_id: [32]u8, now: i64) request.Grant {
    return .{
        .version = request.GRANT_VERSION,
        .issuer_key = [_]u8{0x88} ** 32,
        .verifier_key = verifier_key,
        .job_id = job_id,
        .salt = [_]u8{0x99} ** 32,
        .body_digest = [_]u8{0xAA} ** 32,
        .expires_at = now + 86_400,
        .signature = [_]u8{0} ** 64,
    };
}

test "evalReplay: earned with full evidence" {
    const r = testReplay(.{});
    const rcpt = goodReceipt(r.job_id, r.output_digest, r.output_length);
    const g = goodGrant(r.verifier_key, r.job_id, r.replayed_at);
    const b = evalReplay(r, true, rcpt, true, g, r.replayed_at);
    try testing.expectEqual(ReplayBadge.earned, b);
}

test "evalReplay: every failure mode keeps its own label" {
    const r = testReplay(.{});
    const rcpt = goodReceipt(r.job_id, r.output_digest, r.output_length);
    const g = goodGrant(r.verifier_key, r.job_id, r.replayed_at);
    const now = r.replayed_at;

    // No replay at all.
    try testing.expectEqual(ReplayBadge.no_evidence, evalReplay(null, false, null, false, null, now));
    // Receipt but no replay => worker_only (distinct label, not "not earned").
    try testing.expectEqual(ReplayBadge.worker_only, evalReplay(null, false, rcpt, true, g, now));
    // Bad signature.
    try testing.expectEqual(ReplayBadge.invalid_record, evalReplay(r, false, rcpt, true, g, now));
    // Disputed / unavailable statuses.
    const disp = testReplay(.{ .status = "disputed" });
    try testing.expectEqual(ReplayBadge.disputed, evalReplay(disp, true, rcpt, true, g, now));
    const unav = testReplay(.{ .status = "unavailable" });
    try testing.expectEqual(ReplayBadge.unavailable, evalReplay(unav, true, rcpt, true, g, now));
    // Heterogeneous backend: unknown comparison contract never passes.
    const het = testReplay(.{ .contract = "sampling-v9" });
    try testing.expectEqual(ReplayBadge.heterogeneous_backend, evalReplay(het, true, rcpt, true, g, now));
    // No grant => unauthorized.
    try testing.expectEqual(ReplayBadge.unauthorized, evalReplay(r, true, rcpt, true, null, now));
    // Grant for a different job => unauthorized.
    const wrong_job = goodGrant(r.verifier_key, [_]u8{0xEE} ** 32, now);
    try testing.expectEqual(ReplayBadge.unauthorized, evalReplay(r, true, rcpt, true, wrong_job, now));
    // Expired grant => unauthorized.
    var expired = goodGrant(r.verifier_key, r.job_id, now);
    expired.expires_at = now - 1;
    try testing.expectEqual(ReplayBadge.unauthorized, evalReplay(r, true, rcpt, true, expired, now));
    // Replay but no receipt => missing_receipt.
    try testing.expectEqual(ReplayBadge.missing_receipt, evalReplay(r, true, null, false, g, now));
    // Receipt for a different job => job_mismatch.
    const other_rcpt = goodReceipt([_]u8{0xEE} ** 32, r.output_digest, r.output_length);
    try testing.expectEqual(ReplayBadge.job_mismatch, evalReplay(r, true, other_rcpt, true, g, now));
    // Output digest mismatch => output_mismatch.
    const bad_rcpt = goodReceipt(r.job_id, [_]u8{0x66} ** 32, r.output_length);
    try testing.expectEqual(ReplayBadge.output_mismatch, evalReplay(r, true, bad_rcpt, true, g, now));
    // Output length mismatch => output_mismatch.
    const len_rcpt = goodReceipt(r.job_id, r.output_digest, r.output_length + 1);
    try testing.expectEqual(ReplayBadge.output_mismatch, evalReplay(r, true, len_rcpt, true, g, now));
    // Unverified receipt signature => invalid_record (fail closed).
    try testing.expectEqual(ReplayBadge.invalid_record, evalReplay(r, true, rcpt, false, g, now));
}

test "evalWorker: identity states are distinct" {
    try testing.expectEqual(WorkerBadge.no_offer, evalWorker(false, false, false, false, false));
    try testing.expectEqual(WorkerBadge.invalid_offer, evalWorker(true, false, true, false, true));
    try testing.expectEqual(WorkerBadge.bad_signature, evalWorker(false, false, true, true, true));
    try testing.expectEqual(WorkerBadge.expired, evalWorker(true, true, true, true, true));
    try testing.expectEqual(WorkerBadge.key_mismatch, evalWorker(true, false, false, true, true));
    try testing.expectEqual(WorkerBadge.earned, evalWorker(true, false, true, true, true));
}

test "evalFile: device-checked bytes vs manifest entry" {
    const sha: [32]u8 = [_]u8{0x42} ** 32;
    try testing.expectEqual(FileBadge.no_evidence, evalFile(sha, 10, sha, 10, false));
    try testing.expectEqual(FileBadge.earned, evalFile(sha, 10, sha, 10, true));
    const other: [32]u8 = [_]u8{0x43} ** 32;
    try testing.expectEqual(FileBadge.digest_mismatch, evalFile(sha, 10, other, 10, true));
    try testing.expectEqual(FileBadge.length_mismatch, evalFile(sha, 10, sha, 11, true));
    // Digest mismatch wins even when length also differs (fail-closed order).
    try testing.expectEqual(FileBadge.digest_mismatch, evalFile(sha, 10, other, 11, true));
}

test "evalCatalog: only confirmed earns; every state keeps its label" {
    try testing.expectEqual(CatalogBadge.no_evidence, evalCatalog(.confirmed, false));
    try testing.expectEqual(CatalogBadge.earned, evalCatalog(.confirmed, true));
    try testing.expectEqual(CatalogBadge.pending, evalCatalog(.pending, true));
    try testing.expectEqual(CatalogBadge.reorged, evalCatalog(.reorged, true));
    try testing.expectEqual(CatalogBadge.stale, evalCatalog(.stale, true));
    try testing.expectEqual(CatalogBadge.invalid_record, evalCatalog(.invalid_record, true));
    try testing.expectEqual(CatalogBadge.invalid_proof, evalCatalog(.invalid_proof, true));
    try testing.expectEqual(CatalogBadge.leaf_not_included, evalCatalog(.leaf_not_included, true));
}

test "BadgeSet: exactly four fields, no aggregate slot" {
    const info = @typeInfo(BadgeSet);
    try testing.expectEqual(@as(usize, 4), info.@"struct".fields.len);
    // allEarned is an exit-code helper, not a badge: it must not appear as a
    // field of BadgeSet.
    inline for (info.@"struct".fields) |f| {
        try testing.expect(std.mem.indexOf(u8, f.name, "all") == null);
    }
}

test "render: four distinct lines always; no generic 'all verified'" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const mixed = BadgeSet{
        .catalog = .earned,
        .file = .digest_mismatch,
        .worker = .expired,
        .replay = .worker_only,
    };
    const text = try render(a, mixed, .{ .catalog = "block_ref=100 depth=6" });
    defer a.free(text);

    // Exactly four lines, one per badge, each with its own label + state.
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    var earned_count: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        lines += 1;
        if (std.mem.indexOf(u8, line, ": earned") != null) earned_count += 1;
    }
    try testing.expectEqual(@as(usize, 4), lines);
    try testing.expectEqual(@as(usize, 1), earned_count); // only catalog earned
    try testing.expect(std.mem.indexOf(u8, text, "catalog-anchored: earned (block_ref=100 depth=6)") != null);
    try testing.expect(std.mem.indexOf(u8, text, "file-verified: digest_mismatch") != null);
    try testing.expect(std.mem.indexOf(u8, text, "worker-identity: expired") != null);
    try testing.expect(std.mem.indexOf(u8, text, "replay-verified: worker_only") != null);

    // No aggregate wording anywhere, even for an all-earned set.
    const all = BadgeSet{ .catalog = .earned, .file = .earned, .worker = .earned, .replay = .earned };
    const text2 = try render(a, all, .{});
    defer a.free(text2);
    var lower_buf = try a.alloc(u8, text2.len);
    defer a.free(lower_buf);
    for (text2, 0..) |c, i| lower_buf[i] = std.ascii.toLower(c);
    try testing.expect(std.mem.indexOf(u8, lower_buf, "all verified") == null);
    try testing.expect(std.mem.indexOf(u8, lower_buf, "all-verified") == null);
    try testing.expect(std.mem.indexOf(u8, lower_buf, "aggregate") == null);
    // Still four separate lines when everything earned — no collapsing.
    var l2: usize = 0;
    var it2 = std.mem.splitScalar(u8, text2, '\n');
    while (it2.next()) |line| {
        if (line.len > 0) l2 += 1;
    }
    try testing.expectEqual(@as(usize, 4), l2);
    try testing.expect(allEarned(all));
    try testing.expect(!allEarned(mixed));
}
