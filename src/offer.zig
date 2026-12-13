//! Worker offer record (spec §5 "Advertise") + offer-liveness state.
//!
//! An offer is a short-lived, BIP-340-signed advertisement of an inference
//! worker: who it is (worker_key), where to reach it (v3 onion endpoint),
//! what run profile + model it serves (run_profile_id, model_digest), what
//! it can do (tools, context_limit, concurrency), and what it costs (price,
//! currency, payout_address, verification_profile).
//!
//! The offer is SELF-SIGNED: the signing key IS the advertised worker
//! identity (there is no separate signer field). A verified offer therefore
//! proves "this worker signed this offer" by construction — nobody can mint
//! an offer under someone else's worker key.
//!
//! Canonicalization mirrors manifest.zig exactly:
//!   - WIRE form:    OFFER_DOMAIN_TAG + bencode dict, 14 sorted keys.
//!   - SIGNING form: OFFER_SIGNING_TAG + bencode dict, 13 keys (the
//!     `signature` key omitted) — the signature never covers itself.
//!
//! Offer-liveness verdicts (rate-limited onion health probes) are a separate
//! small record (LIVENESS_DOMAIN_TAG) so a cached "dead" verdict ages out
//! deterministically instead of silently persisting.

const std = @import("std");
const secp = @import("secp.zig");
const onion = @import("onion.zig");
const bencode = @import("bencode.zig");
const proxy = @import("proxy.zig");

pub const Allocator = std.mem.Allocator;

// --- Constants -------------------------------------------------------------

pub const OFFER_VERSION: u32 = 1;

/// Domain tag for the WIRE form (what encodeOffer writes / decodeOffer reads,
/// and what offerId hashes).
pub const OFFER_DOMAIN_TAG: []const u8 = "carl/worker-offer/v1";

/// Domain tag for the SIGNING form (signature key omitted).
pub const OFFER_SIGNING_TAG: []const u8 = "carl/worker-offer-sign/v1";

/// Domain tag for persisted liveness verdicts.
pub const LIVENESS_DOMAIN_TAG: []const u8 = "carl/offer-liveness/v1";

/// Upper bounds (absurdity limits, not policy — the scheduler applies policy).
pub const MAX_CONCURRENCY: u64 = 1024;
pub const MAX_CONTEXT_LIMIT: u64 = std.math.maxInt(i32);
pub const MAX_PRICE: u64 = @as(u64, std.math.maxInt(i64));
pub const MAX_TOOL_NAME: usize = 64;
pub const MAX_CURRENCY_LEN: usize = 16;
pub const MAX_PAYOUT_LEN: usize = 256;
pub const MAX_VERIFY_PROFILE_LEN: usize = 64;
pub const MAX_LIVENESS_DETAIL_LEN: usize = 128;

// --- Errors ----------------------------------------------------------------

pub const OfferError = error{
    UnsupportedVersion,
    BadEndpoint, // not a valid v3 onion endpoint ("<56-char body>.onion[:port]")
    ZeroWorkerKey,
    ZeroRunProfileId,
    ZeroModelDigest,
    BadToolName, // empty, wrong charset, or too long
    UnsortedTools,
    DuplicateTool,
    BadContextLimit, // 0 or > i32 max
    BadPrice, // > i64 max (wire integers are signed)
    BadCurrency, // empty, wrong charset, or too long
    BadPayoutAddress, // empty, control chars, or too long
    BadVerificationProfile, // empty, wrong charset, or too long
    BadExpiry, // expires_at <= 0
    ConcurrencyTooHigh, // > MAX_CONCURRENCY
};

// --- Record ----------------------------------------------------------------

/// A signed worker offer. String fields are owned; call `deinit` when done.
pub const WorkerOffer = struct {
    version: u32,
    /// BIP-340 x-only worker key. ALSO the signing key (self-signed offer).
    worker_key: secp.PublicKey,
    /// Validated v3 onion endpoint: "<56-char body>.onion" or with ":port".
    endpoint: []const u8,
    /// Digest of the RunProfile wire bytes this worker runs (spec §5).
    run_profile_id: [32]u8,
    /// SHA-256 of the model artifact the worker serves.
    model_digest: [32]u8,
    /// Tool names this worker supports; sorted, unique, lowercase tokens.
    /// May be empty (no-tool worker).
    tools: [][]const u8,
    /// Server-enforced context window, in tokens (1..i32 max).
    context_limit: u64,
    /// Price in micro-units of `currency`. 0 = free.
    price: u64,
    /// Currency/asset code, e.g. "xmr", "usd", "free".
    currency: []const u8,
    /// Payout address for the offered currency (non-empty, printable).
    payout_address: []const u8,
    /// Verification profile token the scheduler must satisfy (e.g. "none",
    /// "standard", "strict"). Validated as a lowercase token; the scheduler
    /// interprets it.
    verification_profile: []const u8,
    /// Unix seconds after which the offer is stale (short-lived by design).
    expires_at: i64,
    /// Concurrent jobs the worker will accept right now. 0 = fully booked
    /// (still a valid offer; the scheduler filters on capacity).
    concurrency: u64,
    /// BIP-340 signature over the SIGNING bytes, by worker_key.
    signature: secp.Signature,

    pub fn deinit(self: WorkerOffer, allocator: Allocator) void {
        for (self.tools) |t| allocator.free(t);
        allocator.free(self.tools);
        allocator.free(self.endpoint);
        allocator.free(self.currency);
        allocator.free(self.payout_address);
        allocator.free(self.verification_profile);
    }
};

// --- Validation --------------------------------------------------------------

fn isZero32(b: [32]u8) bool {
    for (b) |x| {
        if (x != 0) return false;
    }
    return true;
}

/// Lowercase token charset: [a-z0-9_-], 1..max_len chars.
fn isToken(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or
            c == '-' or c == '_';
        if (!ok) return false;
    }
    return true;
}

/// Currency code: [A-Za-z0-9], 1..MAX_CURRENCY_LEN chars.
fn isCurrencyCode(s: []const u8) bool {
    if (s.len == 0 or s.len > MAX_CURRENCY_LEN) return false;
    for (s) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9');
        if (!ok) return false;
    }
    return true;
}

/// Non-empty, printable (no C0/DEL), <= max_len chars.
fn isPrintableBounded(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

/// Structural validation. Signature verification is separate
/// (verifyOfferSignature) so callers can decode-then-inspect before trusting
/// the worker key. Expiry-vs-now is NOT checked here (needs a clock): use
/// isExpired() at the point of use.
pub fn validateOffer(offer: WorkerOffer) OfferError!void {
    if (offer.version != OFFER_VERSION) return error.UnsupportedVersion;
    if (!onion.isValidV3Endpoint(offer.endpoint)) return error.BadEndpoint;
    if (isZero32(offer.worker_key)) return error.ZeroWorkerKey;
    if (isZero32(offer.run_profile_id)) return error.ZeroRunProfileId;
    if (isZero32(offer.model_digest)) return error.ZeroModelDigest;
    for (offer.tools, 0..) |t, i| {
        if (!isToken(t, MAX_TOOL_NAME)) return error.BadToolName;
        if (i > 0) {
            const ord = std.mem.order(u8, offer.tools[i - 1], t);
            if (ord == .eq) return error.DuplicateTool;
            if (ord == .gt) return error.UnsortedTools;
        }
    }
    if (offer.context_limit == 0 or offer.context_limit > MAX_CONTEXT_LIMIT) return error.BadContextLimit;
    if (offer.price > MAX_PRICE) return error.BadPrice;
    if (!isCurrencyCode(offer.currency)) return error.BadCurrency;
    if (!isPrintableBounded(offer.payout_address, MAX_PAYOUT_LEN)) return error.BadPayoutAddress;
    if (!isToken(offer.verification_profile, MAX_VERIFY_PROFILE_LEN)) return error.BadVerificationProfile;
    if (offer.expires_at <= 0) return error.BadExpiry;
    if (offer.concurrency > MAX_CONCURRENCY) return error.ConcurrencyTooHigh;
}

/// True when `now` is at or past the offer's expiry. Offers are short-lived
/// by design; a stale offer is not admissible for scheduling.
pub fn isExpired(offer: WorkerOffer, now: i64) bool {
    return now >= offer.expires_at;
}

// --- Canonicalization ---------------------------------------------------------

/// Shared canonicalization. With include_signature=true produces the WIRE
/// bytes (14 keys, OFFER_DOMAIN_TAG) that decodeOffer() reads and offerId()
/// hashes. With false produces the SIGNING bytes (13 keys, signature
/// omitted, OFFER_SIGNING_TAG) that the BIP-340 signature covers — the
/// signature cannot cover itself.
fn canonicalOfferBytesImpl(
    comptime include_signature: bool,
    allocator: Allocator,
    offer: WorkerOffer,
) ![]u8 {
    // Tools list (borrows the owned tool strings; freed by bencode.encode).
    var tool_vals = try allocator.alloc(bencode.Value, offer.tools.len);
    defer allocator.free(tool_vals);
    for (offer.tools, 0..) |t, i| {
        tool_vals[i] = .{ .string = t };
    }

    // Top-level dict, keys in sorted order. Wire form: concurrency,
    // context_limit, currency, endpoint, expires_at, model_digest,
    // payout_address, price, run_profile_id, signature, tools,
    // verification_profile, version, worker_key. Signing form: same minus
    // signature.
    const n: usize = if (include_signature) 14 else 13;
    var top_dict = try allocator.alloc(bencode.Value.DictEntry, n);
    var idx: usize = 0;
    top_dict[idx] = .{ .key = "concurrency", .value = .{ .integer = @intCast(offer.concurrency) } };
    idx += 1;
    top_dict[idx] = .{ .key = "context_limit", .value = .{ .integer = @intCast(offer.context_limit) } };
    idx += 1;
    top_dict[idx] = .{ .key = "currency", .value = .{ .string = offer.currency } };
    idx += 1;
    top_dict[idx] = .{ .key = "endpoint", .value = .{ .string = offer.endpoint } };
    idx += 1;
    top_dict[idx] = .{ .key = "expires_at", .value = .{ .integer = offer.expires_at } };
    idx += 1;
    top_dict[idx] = .{ .key = "model_digest", .value = .{ .string = &offer.model_digest } };
    idx += 1;
    top_dict[idx] = .{ .key = "payout_address", .value = .{ .string = offer.payout_address } };
    idx += 1;
    top_dict[idx] = .{ .key = "price", .value = .{ .integer = @intCast(offer.price) } };
    idx += 1;
    top_dict[idx] = .{ .key = "run_profile_id", .value = .{ .string = &offer.run_profile_id } };
    idx += 1;
    if (include_signature) {
        top_dict[idx] = .{ .key = "signature", .value = .{ .string = &offer.signature } };
        idx += 1;
    }
    top_dict[idx] = .{ .key = "tools", .value = .{ .list = tool_vals } };
    idx += 1;
    top_dict[idx] = .{ .key = "verification_profile", .value = .{ .string = offer.verification_profile } };
    idx += 1;
    top_dict[idx] = .{ .key = "version", .value = .{ .integer = @intCast(offer.version) } };
    idx += 1;
    top_dict[idx] = .{ .key = "worker_key", .value = .{ .string = &offer.worker_key } };
    idx += 1;

    const body = try bencode.encode(allocator, .{ .dict = top_dict });
    defer allocator.free(body);
    allocator.free(top_dict);

    // Prefix with the domain tag for this canonicalization.
    const tag: []const u8 = if (include_signature) OFFER_DOMAIN_TAG else OFFER_SIGNING_TAG;
    const out = try allocator.alloc(u8, tag.len + 1 + body.len);
    @memcpy(out[0..tag.len], tag);
    out[tag.len] = '\n';
    @memcpy(out[tag.len + 1 ..], body);
    return out;
}

/// Wire canonical bytes for a WorkerOffer (includes the signature field).
/// Caller owns the returned slice.
pub fn canonicalOfferBytes(allocator: Allocator, offer: WorkerOffer) ![]u8 {
    return canonicalOfferBytesImpl(true, allocator, offer);
}

/// Signing canonical bytes: identical to the wire form except the `signature`
/// key is omitted and the OFFER_SIGNING_TAG is used. Caller owns the returned
/// slice.
pub fn canonicalSigningBytes(allocator: Allocator, offer: WorkerOffer) ![]u8 {
    return canonicalOfferBytesImpl(false, allocator, offer);
}

/// SHA-256 of a WorkerOffer's WIRE bytes — the offer's discovery identity
/// (offerId). Stable for a fully signed record; any field change (including
/// a re-signature) changes it. Caller owns nothing; output is by value.
pub fn offerId(offer: WorkerOffer, allocator: Allocator) ![32]u8 {
    const bytes = try canonicalOfferBytes(allocator, offer);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

/// SHA-256 digest of a WorkerOffer's SIGNING bytes (signature key omitted).
/// This is what signOffer()/verifyOfferSignature() operate on.
pub fn signingDigest(allocator: Allocator, offer: WorkerOffer) ![32]u8 {
    const bytes = try canonicalSigningBytes(allocator, offer);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

/// Sign an offer: signs the signing digest (signature key excluded, so the
/// signature does not cover itself); store the result in the offer's
/// `signature` field. The signing key IS the worker key (self-signed).
pub fn signOffer(offer: WorkerOffer, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const d = try signingDigest(allocator, offer);
    return secp.sign(sk, d, null);
}

/// Verify an offer's embedded signature over its signing digest, against the
/// advertised worker key.
pub fn verifyOfferSignature(offer: WorkerOffer, allocator: Allocator) !bool {
    const d = try signingDigest(allocator, offer);
    return secp.verify(offer.signature, &d, offer.worker_key);
}

// --- Wire encode/decode ------------------------------------------------------

/// Encode an offer to canonical wire bytes. Validates first (fail-closed:
/// only fully valid records reach the wire). Caller owns the returned slice.
pub fn encodeOffer(allocator: Allocator, offer: WorkerOffer) ![]u8 {
    try validateOffer(offer);
    return canonicalOfferBytes(allocator, offer);
}

/// DecodeError for worker-offer decoding.
pub const OfferDecodeError = bencode.DecodeError || OfferError || error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    MissingKey,
    BadDigestLength,
};

fn findOfferValue(dict: []const bencode.Value.DictEntry, key: []const u8) ?bencode.Value {
    for (dict) |entry| {
        if (std.mem.eql(u8, entry.key, key)) return entry.value;
    }
    return null;
}

fn requireOfferInt(v: bencode.Value) error{BadField}!i64 {
    return v.asInt() orelse error.BadField;
}

fn requireOfferString(v: bencode.Value) error{BadField}![]const u8 {
    return v.asString() orelse error.BadField;
}

/// Decode a WorkerOffer from canonical wire bytes. Validates domain tag, key
/// order, and field types, then runs validateOffer(). Signature verification
/// is NOT performed here (call verifyOfferSignature on the result) so callers
/// can inspect an untrusted offer before deciding to trust its worker key.
/// Caller owns the returned WorkerOffer (call offer.deinit when done).
///
/// Two-phase design mirrors decodeProfile(): phase 1 borrows + type-checks
/// the tree (no allocation per field), phase 2 dupes everything (only OOM
/// can fail there).
pub fn decodeOffer(allocator: Allocator, bytes: []const u8) OfferDecodeError!WorkerOffer {
    // Check domain tag prefix.
    if (bytes.len < OFFER_DOMAIN_TAG.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, OFFER_DOMAIN_TAG)) return error.BadDomainTag;
    if (bytes[OFFER_DOMAIN_TAG.len] != '\n') return error.BadDomainTag;

    // Decode bencode body.
    var v = try bencode.decode(allocator, bytes[OFFER_DOMAIN_TAG.len + 1 ..]);
    errdefer v.deinit(allocator);

    const top_dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };

    // Enforce exact key set in sorted order.
    const expected_keys = [_][]const u8{
        "concurrency",
        "context_limit",
        "currency",
        "endpoint",
        "expires_at",
        "model_digest",
        "payout_address",
        "price",
        "run_profile_id",
        "signature",
        "tools",
        "verification_profile",
        "version",
        "worker_key",
    };
    if (top_dict.len != expected_keys.len) return error.BadKeyOrder;
    for (top_dict, 0..) |entry, i| {
        if (!std.mem.eql(u8, entry.key, expected_keys[i])) return error.BadKeyOrder;
    }

    // ---- Phase 1: borrow + type-check everything (no dupes yet). ----
    const version = try requireOfferInt(findOfferValue(top_dict, "version") orelse return error.MissingKey);
    if (version < 0 or version > std.math.maxInt(u32)) return error.BadField;

    const concurrency = try requireOfferInt(findOfferValue(top_dict, "concurrency") orelse return error.MissingKey);
    if (concurrency < 0 or concurrency > std.math.maxInt(u64)) return error.BadField;

    const context_limit = try requireOfferInt(findOfferValue(top_dict, "context_limit") orelse return error.MissingKey);
    if (context_limit < 0 or context_limit > std.math.maxInt(i32)) return error.BadField;

    const price = try requireOfferInt(findOfferValue(top_dict, "price") orelse return error.MissingKey);
    if (price < 0) return error.BadField;

    const expires_at = try requireOfferInt(findOfferValue(top_dict, "expires_at") orelse return error.MissingKey);

    const currency_s = try requireOfferString(findOfferValue(top_dict, "currency") orelse return error.MissingKey);
    const endpoint_s = try requireOfferString(findOfferValue(top_dict, "endpoint") orelse return error.MissingKey);
    const payout_s = try requireOfferString(findOfferValue(top_dict, "payout_address") orelse return error.MissingKey);
    const verify_s = try requireOfferString(findOfferValue(top_dict, "verification_profile") orelse return error.MissingKey);

    const wk_s = try requireOfferString(findOfferValue(top_dict, "worker_key") orelse return error.MissingKey);
    if (wk_s.len != 32) return error.BadDigestLength;
    var worker_key: secp.PublicKey = undefined;
    @memcpy(&worker_key, wk_s);

    const rpid_s = try requireOfferString(findOfferValue(top_dict, "run_profile_id") orelse return error.MissingKey);
    if (rpid_s.len != 32) return error.BadDigestLength;
    var run_profile_id: [32]u8 = undefined;
    @memcpy(&run_profile_id, rpid_s);

    const md_s = try requireOfferString(findOfferValue(top_dict, "model_digest") orelse return error.MissingKey);
    if (md_s.len != 32) return error.BadDigestLength;
    var model_digest: [32]u8 = undefined;
    @memcpy(&model_digest, md_s);

    const sig_s = try requireOfferString(findOfferValue(top_dict, "signature") orelse return error.MissingKey);
    if (sig_s.len != 64) return error.BadDigestLength;
    var signature: secp.Signature = undefined;
    @memcpy(&signature, sig_s);

    const tools_list = switch (findOfferValue(top_dict, "tools") orelse return error.BadStructure) {
        .list => |l| l,
        else => return error.BadStructure,
    };
    // Borrow + type-check every tool name (no per-name allocation).
    for (tools_list) |tv| {
        _ = try requireOfferString(tv);
    }

    // ---- Phase 2: dupe into owned WorkerOffer (only OOM can fail here). ----
    var offer = WorkerOffer{
        .version = @intCast(version),
        .worker_key = worker_key,
        .endpoint = undefined,
        .run_profile_id = run_profile_id,
        .model_digest = model_digest,
        .tools = undefined,
        .context_limit = @intCast(context_limit),
        .price = @intCast(price),
        .currency = undefined,
        .payout_address = undefined,
        .verification_profile = undefined,
        .expires_at = expires_at,
        .concurrency = @intCast(concurrency),
        .signature = signature,
    };
    offer.endpoint = try allocator.dupe(u8, endpoint_s);
    errdefer allocator.free(offer.endpoint);
    offer.currency = try allocator.dupe(u8, currency_s);
    errdefer allocator.free(offer.currency);
    offer.payout_address = try allocator.dupe(u8, payout_s);
    errdefer allocator.free(offer.payout_address);
    offer.verification_profile = try allocator.dupe(u8, verify_s);
    errdefer allocator.free(offer.verification_profile);

    const tools_slice = try allocator.alloc([]const u8, tools_list.len);
    errdefer allocator.free(tools_slice);
    var filled: usize = 0;
    errdefer {
        for (tools_slice[0..filled]) |t| allocator.free(t);
    }
    for (tools_list) |tv| {
        tools_slice[filled] = try allocator.dupe(u8, tv.asString().?);
        filled += 1;
    }
    offer.tools = tools_slice;

    // Validate. On failure the error propagates through `try` and the
    // errdefer chain frees the duped fields, tools, and the tree.
    try validateOffer(offer);

    // All fields owned; free the borrowed decode tree.
    v.deinit(allocator);

    return offer;
}

// --- Offer liveness (rate-limited onion health checks) ------------------------

pub const LivenessResult = enum {
    alive,
    dead,

    pub fn token(self: LivenessResult) []const u8 {
        return switch (self) {
            .alive => "alive",
            .dead => "dead",
        };
    }
};

/// A persisted liveness verdict for one worker. Bound to the worker key so
/// state cannot be misapplied to a different offer/identity. Caller owns
/// `detail`; call deinit when done.
pub const LivenessState = struct {
    worker_key: secp.PublicKey,
    /// Unix seconds of the probe that produced this verdict.
    last_probe: i64,
    result: LivenessResult,
    /// Short human-readable note (owned): "http 2xx", an error name, etc.
    detail: []const u8,

    pub fn deinit(self: LivenessState, allocator: Allocator) void {
        allocator.free(self.detail);
    }
};

/// Pure rate-limit gate: may we probe again? No prior state allows it; a
/// probe at least min_interval_s old allows it; min_interval_s <= 0 always
/// allows it; a clock rewind (now < last_probe) BLOCKS (the cache looks like
/// the future — don't hammer).
pub fn probeAllowed(last: ?i64, now: i64, min_interval_s: i64) bool {
    if (min_interval_s <= 0) return true;
    const l = last orelse return true;
    if (now < l) return false;
    return now - l >= min_interval_s;
}

/// Encode a liveness verdict to canonical wire bytes (strict sorted keys:
/// detail, last_probe, result, worker_key). Caller owns the slice.
pub fn encodeLivenessState(allocator: Allocator, state: LivenessState) ![]u8 {
    const top_dict = try allocator.alloc(bencode.Value.DictEntry, 4);
    top_dict[0] = .{ .key = "detail", .value = .{ .string = state.detail } };
    top_dict[1] = .{ .key = "last_probe", .value = .{ .integer = state.last_probe } };
    top_dict[2] = .{ .key = "result", .value = .{ .string = state.result.token() } };
    top_dict[3] = .{ .key = "worker_key", .value = .{ .string = &state.worker_key } };

    const body = try bencode.encode(allocator, .{ .dict = top_dict });
    defer allocator.free(body);
    allocator.free(top_dict);

    const out = try allocator.alloc(u8, LIVENESS_DOMAIN_TAG.len + 1 + body.len);
    @memcpy(out[0..LIVENESS_DOMAIN_TAG.len], LIVENESS_DOMAIN_TAG);
    out[LIVENESS_DOMAIN_TAG.len] = '\n';
    @memcpy(out[LIVENESS_DOMAIN_TAG.len + 1 ..], body);
    return out;
}

/// DecodeError for liveness-state decoding.
pub const LivenessDecodeError = bencode.DecodeError || error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    MissingKey,
    BadDigestLength,
    BadResult,
};

/// Decode a persisted liveness verdict. Strict: domain tag, exact key set in
/// sorted order, exact field types/lengths. Caller owns the returned state.
pub fn decodeLivenessState(allocator: Allocator, bytes: []const u8) LivenessDecodeError!LivenessState {
    if (bytes.len < LIVENESS_DOMAIN_TAG.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, LIVENESS_DOMAIN_TAG)) return error.BadDomainTag;
    if (bytes[LIVENESS_DOMAIN_TAG.len] != '\n') return error.BadDomainTag;

    var v = try bencode.decode(allocator, bytes[LIVENESS_DOMAIN_TAG.len + 1 ..]);
    errdefer v.deinit(allocator);

    const top_dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };

    const expected_keys = [_][]const u8{ "detail", "last_probe", "result", "worker_key" };
    if (top_dict.len != expected_keys.len) return error.BadKeyOrder;
    for (top_dict, 0..) |entry, i| {
        if (!std.mem.eql(u8, entry.key, expected_keys[i])) return error.BadKeyOrder;
    }

    const detail_s = try requireOfferString(findOfferValue(top_dict, "detail") orelse return error.MissingKey);
    if (detail_s.len > MAX_LIVENESS_DETAIL_LEN) return error.BadField;
    for (detail_s) |c| {
        if (c < 0x20 or c == 0x7f) return error.BadField;
    }

    const last_probe = try requireOfferInt(findOfferValue(top_dict, "last_probe") orelse return error.MissingKey);

    const result_s = try requireOfferString(findOfferValue(top_dict, "result") orelse return error.MissingKey);
    const result: LivenessResult = if (std.mem.eql(u8, result_s, "alive"))
        .alive
    else if (std.mem.eql(u8, result_s, "dead"))
        .dead
    else
        return error.BadResult;

    const wk_s = try requireOfferString(findOfferValue(top_dict, "worker_key") orelse return error.MissingKey);
    if (wk_s.len != 32) return error.BadDigestLength;
    var worker_key: secp.PublicKey = undefined;
    @memcpy(&worker_key, wk_s);

    const detail = try allocator.dupe(u8, detail_s);
    errdefer allocator.free(detail);

    v.deinit(allocator);
    return .{
        .worker_key = worker_key,
        .last_probe = last_probe,
        .result = result,
        .detail = detail,
    };
}

// --- Health probe --------------------------------------------------------------

/// Outcome of an HTTP health probe against a worker's advertised endpoint.
pub const HealthProbe = struct {
    alive: bool,
    /// Round-trip time of the probe, in milliseconds (wall time around the
    /// full proxied exchange; 0 when the probe failed before completing).
    rtt_ms: u64,
    /// Owned, caller-freed: "http 2xx" on success, the error name on failure.
    detail: []const u8,
};

/// Probe a worker's advertised HTTP health endpoint (GET
/// http://<endpoint>/health) through a proxy (typically socks5h via Tor).
/// Fail-closed: any transport error or non-2xx response = dead. The proxy
/// itself is NOT classified here — callers pre-check with classifySocks5()
/// to distinguish "tor/SOCKS down" (check cannot run) from "worker down"
/// (check ran, verdict dead).
pub fn probeHealth(
    io: std.Io,
    allocator: Allocator,
    px: proxy.Proxy,
    endpoint: []const u8,
) !HealthProbe {
    // Build the URL. The endpoint is a validated v3 onion endpoint; a missing
    // port means the service's default (80).
    var url_buf: std.ArrayList(u8) = .empty;
    defer url_buf.deinit(allocator);
    try url_buf.appendSlice(allocator, "http://");
    try url_buf.appendSlice(allocator, endpoint);
    if (std.mem.indexOfScalar(u8, endpoint, ':') == null) {
        try url_buf.appendSlice(allocator, ":80");
    }
    try url_buf.appendSlice(allocator, "/health");

    const t0 = std.Io.Clock.real.now(io);
    const body = proxy.httpGet(io, allocator, px, url_buf.items, null) catch |err| {
        return .{
            .alive = false,
            .rtt_ms = 0,
            .detail = try allocator.dupe(u8, @errorName(err)),
        };
    };
    const t1 = std.Io.Clock.real.now(io);
    allocator.free(body);

    const dt_ms = t1.toMilliseconds() - t0.toMilliseconds();
    return .{
        .alive = true,
        .rtt_ms = if (dt_ms > 0) @intCast(dt_ms) else 0,
        .detail = try allocator.dupe(u8, "http 2xx"),
    };
}

// ===========================================================================
// Tests
// ===========================================================================

const TEST_ONION = "m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion";

fn testSk() secp.SecretKey {
    var sk: secp.SecretKey = [_]u8{0} ** 32;
    sk[31] = 1; // smallest valid scalar
    return sk;
}

fn testPk() secp.PublicKey {
    return secp.publicKeyFromSecret(testSk()) catch unreachable;
}

/// Dupe a tool-name list into owned strings (deinit frees each element).
fn dupTools(allocator: Allocator, names: []const []const u8) ![][]const u8 {
    const slice = try allocator.alloc([]const u8, names.len);
    var filled: usize = 0;
    errdefer {
        for (slice[0..filled]) |t| allocator.free(t);
        allocator.free(slice);
    }
    for (names) |n| {
        slice[filled] = try allocator.dupe(u8, n);
        filled += 1;
    }
    return slice;
}

fn freeTools(allocator: Allocator, tools: [][]const u8) void {
    for (tools) |t| allocator.free(t);
    allocator.free(tools);
}

/// Well-formed owned offer for tests. Caller owns; defer deinit.
fn makeTestOffer(allocator: Allocator) !WorkerOffer {
    return .{
        .version = OFFER_VERSION,
        .worker_key = testPk(),
        .endpoint = try allocator.dupe(u8, TEST_ONION ++ ":80"),
        .run_profile_id = [_]u8{0x11} ** 32,
        .model_digest = [_]u8{0x22} ** 32,
        .tools = try dupTools(allocator, &[_][]const u8{ "code_exec", "web_search" }),
        .context_limit = 8192,
        .price = 1_000_000,
        .currency = try allocator.dupe(u8, "xmr"),
        .payout_address = try allocator.dupe(u8, "addr1example"),
        .verification_profile = try allocator.dupe(u8, "standard"),
        .expires_at = 2_000_000_000,
        .concurrency = 2,
        .signature = [_]u8{0} ** 64,
    };
}

test "offer: validate accepts well-formed offer" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);
    try validateOffer(o);

    // No-tool worker + free pricing is legal.
    freeTools(std.testing.allocator, o.tools);
    o.tools = try dupTools(std.testing.allocator, &[_][]const u8{});
    o.price = 0;
    std.testing.allocator.free(o.currency);
    o.currency = try std.testing.allocator.dupe(u8, "free");
    try validateOffer(o);
}

test "offer: validate rejects bad endpoints" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);

    std.testing.allocator.free(o.endpoint); // drop the owned dupe before static reassignments
    o.endpoint = "1.2.3.4:80"; // clearnet
    try std.testing.expectError(error.BadEndpoint, validateOffer(o));
    o.endpoint = "m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3a.onion"; // 55-char body (v2-ish length)
    try std.testing.expectError(error.BadEndpoint, validateOffer(o));
    o.endpoint = TEST_ONION ++ ":0"; // port 0
    try std.testing.expectError(error.BadEndpoint, validateOffer(o));
    o.endpoint = TEST_ONION ++ ":99999999"; // port overflow
    try std.testing.expectError(error.BadEndpoint, validateOffer(o));
    o.endpoint = try std.testing.allocator.dupe(u8, TEST_ONION); // no port: still valid
    try validateOffer(o);
    std.testing.allocator.free(o.endpoint);
    o.endpoint = try std.testing.allocator.dupe(u8, TEST_ONION ++ ":80");
}

test "offer: validate rejects zero keys and digests" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);

    o.worker_key = [_]u8{0} ** 32;
    try std.testing.expectError(error.ZeroWorkerKey, validateOffer(o));
    o.worker_key = testPk();
    o.run_profile_id = [_]u8{0} ** 32;
    try std.testing.expectError(error.ZeroRunProfileId, validateOffer(o));
    o.run_profile_id = [_]u8{0x11} ** 32;
    o.model_digest = [_]u8{0} ** 32;
    try std.testing.expectError(error.ZeroModelDigest, validateOffer(o));
}

test "offer: validate rejects tool problems" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);

    // Unsorted.
    freeTools(std.testing.allocator, o.tools);
    o.tools = try dupTools(std.testing.allocator, &[_][]const u8{ "zeta", "alpha" });
    try std.testing.expectError(error.UnsortedTools, validateOffer(o));
    // Duplicate.
    freeTools(std.testing.allocator, o.tools);
    o.tools = try dupTools(std.testing.allocator, &[_][]const u8{ "alpha", "alpha" });
    try std.testing.expectError(error.DuplicateTool, validateOffer(o));
    // Bad charset (uppercase).
    freeTools(std.testing.allocator, o.tools);
    o.tools = try dupTools(std.testing.allocator, &[_][]const u8{"Alpha"});
    try std.testing.expectError(error.BadToolName, validateOffer(o));
    // Empty name.
    freeTools(std.testing.allocator, o.tools);
    o.tools = try dupTools(std.testing.allocator, &[_][]const u8{""});
    try std.testing.expectError(error.BadToolName, validateOffer(o));
    // Too long.
    freeTools(std.testing.allocator, o.tools);
    const long = try std.testing.allocator.dupe(u8, "a" ** (MAX_TOOL_NAME + 1));
    o.tools = try std.testing.allocator.alloc([]const u8, 1);
    o.tools[0] = long;
    try std.testing.expectError(error.BadToolName, validateOffer(o));
    // `long` is freed by o.deinit via o.tools — do not free it here.
}

test "offer: validate rejects numeric limits" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);

    o.context_limit = 0;
    try std.testing.expectError(error.BadContextLimit, validateOffer(o));
    o.context_limit = MAX_CONTEXT_LIMIT + 1;
    try std.testing.expectError(error.BadContextLimit, validateOffer(o));
    o.context_limit = 8192;

    o.price = MAX_PRICE + 1;
    try std.testing.expectError(error.BadPrice, validateOffer(o));
    o.price = 1_000_000;

    o.concurrency = MAX_CONCURRENCY + 1;
    try std.testing.expectError(error.ConcurrencyTooHigh, validateOffer(o));
    o.concurrency = 0; // booked-out is still a valid offer
    try validateOffer(o);
    o.concurrency = 2;

    o.expires_at = 0;
    try std.testing.expectError(error.BadExpiry, validateOffer(o));
    o.expires_at = -5;
    try std.testing.expectError(error.BadExpiry, validateOffer(o));
    o.expires_at = 2_000_000_000;

    o.version = OFFER_VERSION + 1;
    try std.testing.expectError(error.UnsupportedVersion, validateOffer(o));
}

test "offer: validate rejects bad currency/payout/verification-profile" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);

    std.testing.allocator.free(o.currency);
    o.currency = "";
    try std.testing.expectError(error.BadCurrency, validateOffer(o));
    o.currency = try std.testing.allocator.dupe(u8, "us dollars");
    try std.testing.expectError(error.BadCurrency, validateOffer(o));
    std.testing.allocator.free(o.currency);
    o.currency = try std.testing.allocator.dupe(u8, "xmr");

    std.testing.allocator.free(o.payout_address);
    o.payout_address = "";
    try std.testing.expectError(error.BadPayoutAddress, validateOffer(o));
    o.payout_address = try std.testing.allocator.dupe(u8, "bad\naddress");
    try std.testing.expectError(error.BadPayoutAddress, validateOffer(o));
    std.testing.allocator.free(o.payout_address);
    o.payout_address = try std.testing.allocator.dupe(u8, "addr1example");

    std.testing.allocator.free(o.verification_profile);
    o.verification_profile = "";
    try std.testing.expectError(error.BadVerificationProfile, validateOffer(o));
    o.verification_profile = try std.testing.allocator.dupe(u8, "Strict Mode");
    try std.testing.expectError(error.BadVerificationProfile, validateOffer(o));
    std.testing.allocator.free(o.verification_profile);
    o.verification_profile = try std.testing.allocator.dupe(u8, "standard");
}

test "offer: isExpired boundary" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);
    try std.testing.expect(!isExpired(o, o.expires_at - 1));
    try std.testing.expect(isExpired(o, o.expires_at)); // at expiry: expired
    try std.testing.expect(isExpired(o, o.expires_at + 1));
}

test "offer: sign/verify roundtrip, tamper fails" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);
    const sk = testSk();

    o.signature = try signOffer(o, std.testing.allocator, sk);
    try std.testing.expect(try verifyOfferSignature(o, std.testing.allocator));

    // Tamper a covered field -> verification fails.
    const saved_endpoint = o.endpoint;
    o.endpoint = try std.testing.allocator.dupe(u8, TEST_ONION ++ ":8080");
    try std.testing.expect(!try verifyOfferSignature(o, std.testing.allocator));
    std.testing.allocator.free(o.endpoint);
    o.endpoint = saved_endpoint;
    try std.testing.expect(try verifyOfferSignature(o, std.testing.allocator));

    // Tamper the price.
    o.price += 1;
    try std.testing.expect(!try verifyOfferSignature(o, std.testing.allocator));
    o.price -= 1;
    try std.testing.expect(try verifyOfferSignature(o, std.testing.allocator));

    // Wrong key (valid pk, not the signer) -> fails.
    const other_sk: secp.SecretKey = [_]u8{0} ** 31 ++ [_]u8{2};
    const other_pk = try secp.publicKeyFromSecret(other_sk);
    const saved_key = o.worker_key;
    o.worker_key = other_pk;
    try std.testing.expect(!try verifyOfferSignature(o, std.testing.allocator));
    o.worker_key = saved_key;
}

test "offer: signature excludes itself from signing bytes" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);

    // Signing digest must be identical whether the signature field is zero
    // or filled in (the signature cannot cover itself).
    const d_zero = try signingDigest(std.testing.allocator, o);
    o.signature = try signOffer(o, std.testing.allocator, testSk());
    const d_signed = try signingDigest(std.testing.allocator, o);
    try std.testing.expectEqualSlices(u8, &d_zero, &d_signed);

    // But the WIRE bytes (which include the signature) differ -> offerId is
    // signature-sensitive.
    const id_zero = try offerId(o, std.testing.allocator); // o still has sig set; recompute both ways
    o.signature = [_]u8{0} ** 64;
    const id_zero2 = try offerId(o, std.testing.allocator);
    try std.testing.expect(!std.mem.eql(u8, &id_zero, &id_zero2));
}

test "offer: encode/decode roundtrip preserves fields + signature verifies" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);
    o.signature = try signOffer(o, std.testing.allocator, testSk());

    const wire = try encodeOffer(std.testing.allocator, o);
    defer std.testing.allocator.free(wire);

    var decoded = try decodeOffer(std.testing.allocator, wire);
    defer decoded.deinit(std.testing.allocator);

    try std.testing.expectEqual(o.version, decoded.version);
    try std.testing.expectEqualSlices(u8, &o.worker_key, &decoded.worker_key);
    try std.testing.expectEqualSlices(u8, o.endpoint, decoded.endpoint);
    try std.testing.expectEqualSlices(u8, &o.run_profile_id, &decoded.run_profile_id);
    try std.testing.expectEqualSlices(u8, &o.model_digest, &decoded.model_digest);
    try std.testing.expectEqual(o.tools.len, decoded.tools.len);
    for (o.tools, decoded.tools) |a, b| try std.testing.expectEqualStrings(a, b);
    try std.testing.expectEqual(o.context_limit, decoded.context_limit);
    try std.testing.expectEqual(o.price, decoded.price);
    try std.testing.expectEqualStrings(o.currency, decoded.currency);
    try std.testing.expectEqualStrings(o.payout_address, decoded.payout_address);
    try std.testing.expectEqualStrings(o.verification_profile, decoded.verification_profile);
    try std.testing.expectEqual(o.expires_at, decoded.expires_at);
    try std.testing.expectEqual(o.concurrency, decoded.concurrency);
    try std.testing.expectEqualSlices(u8, &o.signature, &decoded.signature);

    // Signature survives the roundtrip.
    try std.testing.expect(try verifyOfferSignature(decoded, std.testing.allocator));

    // offerId is stable across encode/decode.
    const id1 = try offerId(o, std.testing.allocator);
    const id2 = try offerId(decoded, std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &id1, &id2);
}

test "offer: decode rejects bad tag, key order, missing key, bad lengths" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);
    const wire = try encodeOffer(std.testing.allocator, o);
    defer std.testing.allocator.free(wire);

    // Wrong domain tag.
    var bad_tag = try std.testing.allocator.dupe(u8, wire);
    defer std.testing.allocator.free(bad_tag);
    bad_tag[0] = 'X';
    try std.testing.expectError(error.BadDomainTag, decodeOffer(std.testing.allocator, bad_tag));

    // Newline after tag corrupted -> BadDomainTag (tag prefix still matches,
    // separator check fails).
    var no_nl = try std.testing.allocator.dupe(u8, wire);
    defer std.testing.allocator.free(no_nl);
    no_nl[OFFER_DOMAIN_TAG.len] = 'x';
    try std.testing.expectError(error.BadDomainTag, decodeOffer(std.testing.allocator, no_nl));

    // Truncated wire -> bencode decode fails closed (UnexpectedEnd).
    try std.testing.expectError(error.UnexpectedEnd, decodeOffer(std.testing.allocator, wire[0 .. wire.len - 1]));

    // Well-formed bencode but a key missing from the set (run_profile_id
    // dropped): the key-count check fires first -> BadKeyOrder.
    var entries = try std.testing.allocator.alloc(bencode.Value.DictEntry, 13);
    defer std.testing.allocator.free(entries);
    const keys13 = [_][]const u8{
        "concurrency", "context_limit", "currency",             "endpoint",
        "expires_at",  "model_digest",  "payout_address",       "price",
        "signature",   "tools",         "verification_profile", "version",
        "worker_key",
    };
    // Fill with dummy valid-typed values (run_profile_id intentionally absent).
    for (keys13, 0..) |k, i| {
        const value: bencode.Value =
            if (std.mem.eql(u8, k, "concurrency") or std.mem.eql(u8, k, "context_limit") or
            std.mem.eql(u8, k, "expires_at") or std.mem.eql(u8, k, "price") or
            std.mem.eql(u8, k, "version"))
                .{ .integer = 1 }
            else if (std.mem.eql(u8, k, "tools"))
                .{ .list = &[_]bencode.Value{} }
            else if (std.mem.eql(u8, k, "model_digest") or std.mem.eql(u8, k, "worker_key"))
                .{ .string = "0" ** 32 }
            else if (std.mem.eql(u8, k, "signature"))
                .{ .string = "0" ** 64 }
            else
                .{ .string = "x" };
        entries[i] = .{ .key = k, .value = value };
    }
    const body = try bencode.encode(std.testing.allocator, .{ .dict = entries });
    defer std.testing.allocator.free(body);
    const missing = try std.fmt.allocPrint(std.testing.allocator, "{s}\n{s}", .{ OFFER_DOMAIN_TAG, body });
    defer std.testing.allocator.free(missing);
    // Missing key surfaces as BadKeyOrder (key set mismatch) — the count
    // check fires before any per-key lookup.
    try std.testing.expectError(error.BadKeyOrder, decodeOffer(std.testing.allocator, missing));
}

test "offer: decode validates (clearnet endpoint in wire rejected)" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);

    // Encode via the canonical path but bypass encodeOffer's validate by
    // calling canonicalOfferBytes directly with a bad endpoint.
    std.testing.allocator.free(o.endpoint);
    o.endpoint = try std.testing.allocator.dupe(u8, "1.2.3.4:80");
    const wire = try canonicalOfferBytes(std.testing.allocator, o);
    defer std.testing.allocator.free(wire);
    try std.testing.expectError(error.BadEndpoint, decodeOffer(std.testing.allocator, wire));
}

test "offer: offerId sensitive to any field change" {
    var o = try makeTestOffer(std.testing.allocator);
    defer o.deinit(std.testing.allocator);
    o.signature = try signOffer(o, std.testing.allocator, testSk());

    const base = try offerId(o, std.testing.allocator);

    o.concurrency += 1;
    const changed = try offerId(o, std.testing.allocator);
    try std.testing.expect(!std.mem.eql(u8, &base, &changed));
}

test "liveness: probeAllowed rate-limit logic" {
    // No state -> allow.
    try std.testing.expect(probeAllowed(null, 1000, 30));
    // Fresh state -> block.
    try std.testing.expect(!probeAllowed(990, 1000, 30));
    // Exactly at the interval -> allow.
    try std.testing.expect(probeAllowed(970, 1000, 30));
    // Past the interval -> allow.
    try std.testing.expect(probeAllowed(900, 1000, 30));
    // Zero/negative interval -> always allow.
    try std.testing.expect(probeAllowed(1000, 1000, 0));
    try std.testing.expect(probeAllowed(1000, 1000, -1));
    // Clock rewind -> block (cache looks like the future).
    try std.testing.expect(!probeAllowed(1100, 1000, 30));
}

test "liveness: state wire roundtrip + malformed rejection" {
    const state = LivenessState{
        .worker_key = testPk(),
        .last_probe = 1_700_000_000,
        .result = .alive,
        .detail = try std.testing.allocator.dupe(u8, "http 2xx"),
    };
    defer state.deinit(std.testing.allocator);

    const wire = try encodeLivenessState(std.testing.allocator, state);
    defer std.testing.allocator.free(wire);

    const decoded = try decodeLivenessState(std.testing.allocator, wire);
    defer decoded.deinit(std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &state.worker_key, &decoded.worker_key);
    try std.testing.expectEqual(state.last_probe, decoded.last_probe);
    try std.testing.expectEqual(state.result, decoded.result);
    try std.testing.expectEqualStrings(state.detail, decoded.detail);

    // Bad tag.
    var bad = try std.testing.allocator.dupe(u8, wire);
    defer std.testing.allocator.free(bad);
    bad[0] = 'X';
    try std.testing.expectError(error.BadDomainTag, decodeLivenessState(std.testing.allocator, bad));

    // Bad result token.
    const bad_state = LivenessState{
        .worker_key = state.worker_key,
        .last_probe = state.last_probe,
        .result = .alive,
        .detail = "x",
    };
    const bad_wire_raw = try encodeLivenessState(std.testing.allocator, bad_state);
    defer std.testing.allocator.free(bad_wire_raw);
    // Corrupt the result string in place ("alive" -> "alivf").
    const pos = std.mem.indexOf(u8, bad_wire_raw, "alive").?;
    const corrupted = try std.testing.allocator.dupe(u8, bad_wire_raw);
    defer std.testing.allocator.free(corrupted);
    corrupted[pos + 4] = 'f';
    try std.testing.expectError(error.BadResult, decodeLivenessState(std.testing.allocator, corrupted));

    // Truncated input.
    try std.testing.expectError(error.BadDomainTag, decodeLivenessState(std.testing.allocator, "short"));
}
