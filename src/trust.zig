//! Trust keys (spec §3): the operator trust registry that gates who may sign
//! carl's canonical records (bootstrap rotations, release manifests, anchor
//! records). Pinned operator keys, signed rotation, rollback protection, and
//! explicit revocation — fail closed everywhere.
//!
//! HARD INVARIANTS:
//!   1. A trust record is only admissible when ALL of:
//!      - signature verifies over the signing-domain digest (sig excluded
//!        from signing bytes — same rule as manifests/anchors/bootstrap),
//!      - the record's signer is pinned by the ACTIVE trust record (or by
//!        the bundled root when nothing was imported),
//!      - `key_epoch` is strictly greater than the active record's epoch
//!        (rollback protection — an older epoch can never win),
//!      - `published_at` is strictly newer than the active record's,
//!      - every key the record claims is not revoked (revoked keys can
//!        never reappear, even in a newer record),
//!      - the record is not expired (`expires_at > now`).
//!   2. Revocation is permanent within the record chain: a key listed in
//!      `revoked` of any accepted record stays revoked forever (the
//!      revocation set only grows — monotone).
//!   3. The bundled root is the floor: a fresh install trusts exactly the
//!      embedded pinned keys; imports rotate WITHIN that trust, never
//!      outside it (signer must be pinned by the active record).
//!
//! Wire format: bencode dict under domain tag `carl/trust-keys/v1` (wire) /
//! `carl/trust-keys-sign/v1` (signing, signature key omitted), all keys
//! byte-sorted. Strict decode: exact key set in sorted order, no extras,
//! no trailing bytes, 32-byte key strings, structural validation.
const std = @import("std");
const Allocator = std.mem.Allocator;
const bencode = @import("bencode.zig");
const secp = @import("secp.zig");
const nostr_config = @import("nostr_config.zig");

const log = std.log.scoped(.trust);

pub const TRUST_VERSION: u32 = 1;
/// Domain tag for the canonical wire bytes (storage, transfer, display hash).
pub const DOMAIN_TAG: []const u8 = "carl/trust-keys/v1";
/// Domain tag for the signature digest input (same dict, `signature` key
/// omitted). Deliberately different from DOMAIN_TAG: a signature produced
/// under one tag is meaningless under the other.
pub const SIGNING_TAG: []const u8 = "carl/trust-keys-sign/v1";
/// At least one operator trust key must be pinned, or nobody can rotate.
pub const MIN_TRUST_KEYS: usize = 1;

pub const TrustError = error{
    UnsupportedVersion,
    TooFewTrustKeys,
    ZeroTrustKey,
    ZeroSigner,
    ZeroSignature,
    InvalidTimeRange,
    BadDomainTag,
    BadStructure,
    BadKeyOrder,
    BadField,
    BadSignature,
    UnknownSigner,
    RevokedKey,
    Expired,
    Regression,
    OutOfMemory,
};

/// One pinned operator key with its mint timestamp (for audit display).
/// `key` is a 32-byte x-only public key; `added_at` is unix seconds.
pub const TrustKey = struct {
    key: secp.PublicKey,
    added_at: i64,
};

/// A signed trust-keys record: the pinned operator key set at `key_epoch`,
/// who signed it, when it expires, and which keys are revoked.
pub const TrustRecord = struct {
    version: u32,
    /// Monotone rotation counter. Rollback protection: an accepted import
    /// must carry a STRICTLY greater epoch than the active record.
    key_epoch: u64,
    /// Unix seconds; the record's publication time. Must be strictly newer
    /// than the active record's (second rollback axis).
    published_at: i64,
    /// Unix seconds; imports with `expires_at <= now` are rejected.
    expires_at: i64,
    /// Pinned operator keys (x-only), sorted by key bytes for canonicality.
    trust_keys: []TrustKey,
    /// Keys revoked by this record (permanently — the revoked set is
    /// monotone across the record chain). Sorted by key bytes.
    revoked: []secp.PublicKey,
    /// BIP-340 public key that produced `signature`.
    signer: secp.PublicKey,
    /// BIP-340 signature over the signing-domain digest.
    signature: secp.Signature,

    pub fn deinit(self: TrustRecord, allocator: Allocator) void {
        for (self.trust_keys) |tk| _ = tk; // fixed-size; no per-key alloc
        allocator.free(self.trust_keys);
        allocator.free(self.revoked);
    }
};

// ---------------------------------------------------------------------------
// Validation (structural — no crypto)
// ---------------------------------------------------------------------------

fn isZero(key: secp.PublicKey) bool {
    for (key) |b| if (b != 0) return false;
    return true;
}

fn isZeroSig(sig: secp.Signature) bool {
    for (sig) |b| if (b != 0) return false;
    return true;
}

/// Structural validation: version, key-set shape/uniqueness/order, zero-key
/// guards, revoked-set shape, and time ordering. Does NOT check the
/// signature (see `verifySignature`) — callers that need trust use
/// `importRecord`.
pub fn validate(r: TrustRecord) TrustError!void {
    if (r.version != TRUST_VERSION) return error.UnsupportedVersion;
    if (r.trust_keys.len < MIN_TRUST_KEYS) return error.TooFewTrustKeys;
    for (r.trust_keys, 0..) |tk, i| {
        if (isZero(tk.key)) return error.ZeroTrustKey;
        // Canonical order: sorted by key bytes, strictly (no dupes).
        if (i > 0) {
            const prev = r.trust_keys[i - 1].key;
            if (std.mem.order(u8, &prev, &tk.key) != .lt) return error.BadField;
        }
    }
    for (r.revoked, 0..) |rk, i| {
        if (isZero(rk)) return error.ZeroTrustKey;
        if (i > 0) {
            if (std.mem.order(u8, &r.revoked[i - 1], &rk) != .lt) return error.BadField;
        }
        // A revoked key must not also be pinned in the same record.
        for (r.trust_keys) |tk| {
            if (std.mem.eql(u8, &tk.key, &rk)) return error.RevokedKey;
        }
    }
    if (isZero(r.signer)) return error.ZeroSigner;
    if (isZeroSig(r.signature)) return error.ZeroSignature;
    if (r.expires_at <= r.published_at) return error.InvalidTimeRange;
}

// ---------------------------------------------------------------------------
// Canonical bytes (bencode + domain tag)
// ---------------------------------------------------------------------------

fn keyListToValue(allocator: Allocator, keys: []const TrustKey) ![]bencode.Value {
    const out = try allocator.alloc(bencode.Value, keys.len);
    errdefer allocator.free(out);
    for (keys, 0..) |tk, i| {
        // Encode as "<hex32>:added_at" so the wire carries the audit stamp
        // while staying a flat string list (simple, strict to decode).
        var hex: [64]u8 = undefined;
        secp.toHex(&tk.key, &hex);
        out[i] = .{ .string = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ &hex, tk.added_at }) };
    }
    return out;
}

fn decodeKeyList(allocator: Allocator, vals: []const bencode.Value) TrustError![]TrustKey {
    const out = try allocator.alloc(TrustKey, vals.len);
    errdefer allocator.free(out);
    for (vals, 0..) |v, i| {
        const s = v.asString() orelse return error.BadField;
        const colon = std.mem.indexOfScalar(u8, s, ':') orelse return error.BadField;
        const hex = s[0..colon];
        const added = std.fmt.parseInt(i64, s[colon + 1 ..], 10) catch return error.BadField;
        if (hex.len != 64) return error.BadField;
        var key: secp.PublicKey = undefined;
        secp.fromHex(hex, &key) catch return error.BadField;
        out[i] = .{ .key = key, .added_at = added };
    }
    return out;
}

fn pkListToValue(allocator: Allocator, keys: []const secp.PublicKey) ![]bencode.Value {
    const out = try allocator.alloc(bencode.Value, keys.len);
    errdefer allocator.free(out);
    // Borrow from the CALLER's slice, not a per-iteration loop copy: `&k`
    // would dangle the moment the loop iteration ends, feeding the encoder
    // dead stack memory (revoked lists failed signature verification).
    for (keys, 0..) |_, i| out[i] = .{ .string = &keys[i] };
    return out;
}

fn decodePkList(allocator: Allocator, vals: []const bencode.Value) TrustError![]secp.PublicKey {
    const out = try allocator.alloc(secp.PublicKey, vals.len);
    errdefer allocator.free(out);
    for (vals, 0..) |v, i| {
        const s = v.asString() orelse return error.BadField;
        if (s.len != 32) return error.BadField;
        @memcpy(&out[i], s);
    }
    return out;
}

/// Shared canonicalization. include_signature=true produces the WIRE bytes
/// (7 keys, DOMAIN_TAG); false the signing form (6 keys, SIGNING_TAG).
fn canonicalBytesImpl(
    comptime include_signature: bool,
    r: TrustRecord,
    allocator: Allocator,
) ![]u8 {
    const tk_vals = try keyListToValue(allocator, r.trust_keys);
    // Free the per-key hex strings AND the list only AFTER encoding — the
    // encoder reads v.string during bencode.encode, so freeing earlier
    // feeds it freed (sentinel-filled) memory.
    defer {
        for (tk_vals) |v| allocator.free(v.string);
        allocator.free(tk_vals);
    }

    const rv_vals = try pkListToValue(allocator, r.revoked);
    defer allocator.free(rv_vals);

    // Top-level dict, keys byte-sorted: expires_at, key_epoch, published_at,
    // revoked, [signature,] signer, trust_keys, version.
    // Wire form has 8 entries; signing form (signature omitted) has 7.
    const n: usize = if (include_signature) 8 else 7;
    const top_dict = try allocator.alloc(bencode.Value.DictEntry, n);
    defer allocator.free(top_dict);
    var idx: usize = 0;
    top_dict[idx] = .{ .key = "expires_at", .value = .{ .integer = r.expires_at } };
    idx += 1;
    top_dict[idx] = .{ .key = "key_epoch", .value = .{ .integer = @intCast(r.key_epoch) } };
    idx += 1;
    top_dict[idx] = .{ .key = "published_at", .value = .{ .integer = r.published_at } };
    idx += 1;
    top_dict[idx] = .{ .key = "revoked", .value = .{ .list = rv_vals } };
    idx += 1;
    if (include_signature) {
        top_dict[idx] = .{ .key = "signature", .value = .{ .string = &r.signature } };
        idx += 1;
    }
    top_dict[idx] = .{ .key = "signer", .value = .{ .string = &r.signer } };
    idx += 1;
    top_dict[idx] = .{ .key = "trust_keys", .value = .{ .list = tk_vals } };
    idx += 1;
    top_dict[idx] = .{ .key = "version", .value = .{ .integer = r.version } };
    idx += 1;

    const body = try bencode.encode(allocator, .{ .dict = top_dict });
    defer allocator.free(body);

    const tag: []const u8 = if (include_signature) DOMAIN_TAG else SIGNING_TAG;
    const out = try allocator.alloc(u8, tag.len + 1 + body.len);
    @memcpy(out[0..tag.len], tag);
    out[tag.len] = '\n';
    @memcpy(out[tag.len + 1 ..], body);
    return out;
}

/// Canonical wire bytes: DOMAIN_TAG ++ "\n" ++ bencode dict with ALL keys
/// (including the signature), keys byte-sorted. Caller owns the result.
pub fn canonicalBytes(r: TrustRecord, allocator: Allocator) ![]u8 {
    return canonicalBytesImpl(true, r, allocator);
}

/// Signature-domain bytes: SIGNING_TAG ++ "\n" ++ bencode dict with every
/// key EXCEPT `signature`, keys byte-sorted. Caller owns the result.
pub fn signingBytes(r: TrustRecord, allocator: Allocator) ![]u8 {
    return canonicalBytesImpl(false, r, allocator);
}

/// SHA-256 over `signingBytes` — the BIP-340 message.
pub fn signingDigest(r: TrustRecord, allocator: Allocator) ![32]u8 {
    const bytes = try signingBytes(r, allocator);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// Sign `r` with `sk` (BIP-340, aux randomness from the configured std.Io).
/// Returns the signature; `r.signature` is NOT mutated (callers assign).
pub fn sign(r: TrustRecord, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const d = try signingDigest(r, allocator);
    return secp.sign(sk, d, null);
}

/// Verify `r.signature` over the signing-domain digest.
pub fn verifySignature(r: TrustRecord, allocator: Allocator) !bool {
    const d = try signingDigest(r, allocator);
    return secp.verify(r.signature, &d, r.signer);
}

// ---------------------------------------------------------------------------
// Encode / decode (wire format)
// ---------------------------------------------------------------------------

/// Encode to canonical wire bytes. Caller owns the result.
pub fn encode(r: TrustRecord, allocator: Allocator) ![]u8 {
    return canonicalBytes(r, allocator);
}

/// Decode canonical wire bytes. Strict: exact domain tag, exact key set in
/// byte-sorted order, no extras, no trailing bytes. Caller owns the result.
/// Signature verification is NOT performed here (call verifySignature on the
/// result) so callers can inspect an untrusted record before trusting it.
pub fn decode(allocator: Allocator, bytes: []const u8) TrustError!TrustRecord {
    if (bytes.len < DOMAIN_TAG.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, DOMAIN_TAG)) return error.BadDomainTag;
    if (bytes[DOMAIN_TAG.len] != '\n') return error.BadDomainTag;

    var v = bencode.decode(allocator, bytes[DOMAIN_TAG.len + 1 ..]) catch |err| {
        return switch (err) {
            error.UnexpectedEnd, error.UnexpectedByte => error.BadStructure,
            else => error.BadStructure,
        };
    };
    defer v.deinit(allocator);

    const top_dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };

    // Exact key set in byte-sorted order: expires_at, key_epoch,
    // published_at, revoked, signature, signer, trust_keys, version.
    const expected_keys = [_][]const u8{
        "expires_at", "key_epoch", "published_at", "revoked", "signature", "signer", "trust_keys", "version",
    };
    if (top_dict.len != expected_keys.len) return error.BadKeyOrder;
    for (top_dict, 0..) |entry, i| {
        if (!std.mem.eql(u8, entry.key, expected_keys[i])) return error.BadKeyOrder;
    }

    const expires_at = top_dict[0].value.asInt() orelse return error.BadField;
    const key_epoch = top_dict[1].value.asInt() orelse return error.BadField;
    const published_at = top_dict[2].value.asInt() orelse return error.BadField;
    if (key_epoch < 0) return error.BadField;

    const revoked_vals = switch (top_dict[3].value) {
        .list => |l| l,
        else => return error.BadField,
    };
    const revoked = try decodePkList(allocator, revoked_vals);
    errdefer allocator.free(revoked);

    const sig_s = top_dict[4].value.asString() orelse return error.BadField;
    if (sig_s.len != 64) return error.BadField;
    var signature: secp.Signature = undefined;
    // Raw 64 bytes — same wire convention as anchor.zig records (the
    // signature is a fixed-size binary blob, not hex on the wire).
    @memcpy(&signature, sig_s);

    const signer_s = top_dict[5].value.asString() orelse return error.BadField;
    if (signer_s.len != 32) return error.BadField;
    var signer: secp.PublicKey = undefined;
    @memcpy(&signer, signer_s);

    const tk_vals = switch (top_dict[6].value) {
        .list => |l| l,
        else => return error.BadField,
    };
    const trust_keys = try decodeKeyList(allocator, tk_vals);

    const version = top_dict[7].value.asInt() orelse return error.BadField;
    if (version < 0 or version > std.math.maxInt(u32)) return error.BadField;

    var r: TrustRecord = .{
        .version = @intCast(version),
        .key_epoch = @intCast(key_epoch),
        .published_at = published_at,
        .expires_at = expires_at,
        .trust_keys = trust_keys,
        .revoked = revoked,
        .signer = signer,
        .signature = signature,
    };
    errdefer r.deinit(allocator);

    try validate(r);
    return r;
}

// ---------------------------------------------------------------------------
// Trust gate (import)
// ---------------------------------------------------------------------------

pub const ImportOptions = struct {
    /// Keys allowed to sign an accepted import: the signer + trust_keys of
    /// the currently active record (bundled root when nothing imported).
    trusted_signers: []const secp.PublicKey,
    /// Keys revoked by any previously accepted record (monotone set).
    previously_revoked: []const secp.PublicKey = &.{},
    /// Wall-clock seconds at import time; records with expires_at <= now
    /// are rejected.
    now: i64,
    /// The currently active record, when one exists. Its key_epoch and
    /// published_at are the rollback floors: an import must be strictly
    /// greater/newer on BOTH axes.
    previous: ?TrustRecord = null,
};

/// Decode + validate + verify + trust-gate a user-supplied trust record.
/// On success the caller owns the returned record.
pub fn importRecord(allocator: Allocator, bytes: []const u8, opts: ImportOptions) TrustError!TrustRecord {
    const r = try decode(allocator, bytes);
    errdefer r.deinit(allocator);

    // Signature must verify over the signing-domain digest.
    if (!try verifySignature(r, allocator)) return error.BadSignature;

    // Trust gate: signer must be pinned by the active record.
    var signer_pinned = false;
    for (opts.trusted_signers) |ts| {
        if (std.mem.eql(u8, &ts, &r.signer)) {
            signer_pinned = true;
            break;
        }
    }
    if (!signer_pinned) return error.UnknownSigner;

    // Revocation gate: no key in the new record may be revoked (the
    // revoked set is monotone — revocation is permanent).
    for (r.trust_keys) |tk| {
        for (opts.previously_revoked) |rk| {
            if (std.mem.eql(u8, &tk.key, &rk)) return error.RevokedKey;
        }
    }
    // The signer itself must not be revoked either.
    for (opts.previously_revoked) |rk| {
        if (std.mem.eql(u8, &rk, &r.signer)) return error.RevokedKey;
    }

    // Expiry gate.
    if (r.expires_at <= opts.now) return error.Expired;

    // Rollback protection: key_epoch strictly greater AND published_at
    // strictly newer than the active record.
    if (opts.previous) |prev| {
        if (r.key_epoch <= prev.key_epoch) return error.Regression;
        if (r.published_at <= prev.published_at) return error.Regression;
    }

    return r;
}

/// The pinned keys of `r` as a flat list (signer first, then trust_keys).
/// Caller owns the returned slice.
pub fn trustedSignersOf(r: TrustRecord, allocator: Allocator) ![]secp.PublicKey {
    const n = r.trust_keys.len + 1;
    const out = try allocator.alloc(secp.PublicKey, n);
    errdefer allocator.free(out);
    out[0] = r.signer;
    for (r.trust_keys, 0..) |tk, i| out[i + 1] = tk.key;
    return out;
}

/// The cumulative revoked set after accepting `r` on top of `prev_revoked`.
/// Caller owns the returned slice.
pub fn mergeRevoked(
    allocator: Allocator,
    prev_revoked: []const secp.PublicKey,
    r: TrustRecord,
) ![]secp.PublicKey {
    var list: std.ArrayList(secp.PublicKey) = .empty;
    errdefer list.deinit(allocator);
    try list.appendSlice(allocator, prev_revoked);
    for (r.revoked) |rk| {
        var dupe = false;
        for (list.items) |existing| {
            if (std.mem.eql(u8, &existing, &rk)) {
                dupe = true;
                break;
            }
        }
        if (!dupe) try list.append(allocator, rk);
    }
    return list.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// Bundled root + on-disk store
// ---------------------------------------------------------------------------

/// The embedded pinned root record (raw canonical bytes). Built at test/E2E
/// time by scripts/trust_gen_root.py or hand-rolled; must always be sound.
pub fn bundledDefault() []const u8 {
    return @embedFile("trust_default.btr");
}

/// Path of the imported-trust store under the carl config dir:
/// `<config>/trust.keys.btr`. Caller owns the result.
pub fn storePath(ctx: nostr_config.Context, allocator: Allocator) ![]u8 {
    const dir = try nostr_config.configDir(ctx, allocator);
    defer allocator.free(dir);
    return std.fmt.allocPrint(allocator, "{s}/trust.keys.btr", .{dir});
}

/// Which record `loadActive` resolved.
pub const ActiveSource = enum { bundled, imported };

/// The active trust record: the imported store file when it exists and is
/// structurally sound and signature-valid; otherwise the bundled pinned
/// root. Caller owns the returned record.
pub fn loadActive(
    ctx: nostr_config.Context,
    allocator: Allocator,
) !struct { record: TrustRecord, source: ActiveSource } {
    const path = try storePath(ctx, allocator);
    defer allocator.free(path);

    // No imported store file → bundled root.
    std.Io.Dir.cwd().access(ctx.io, path, .{}) catch {
        return .{ .record = try loadBundled(allocator), .source = .bundled };
    };

    const data = std.Io.Dir.cwd().readFileAlloc(ctx.io, path, allocator, .limited(256 * 1024)) catch |err| {
        log.warn("imported trust record unreadable ({}); falling back to bundled root", .{err});
        return .{ .record = try loadBundled(allocator), .source = .bundled };
    };
    defer allocator.free(data);

    const imported = decode(allocator, data) catch |err| {
        log.warn("imported trust record malformed ({s}); falling back to bundled root", .{@errorName(err)});
        return .{ .record = try loadBundled(allocator), .source = .bundled };
    };

    const sig_ok = verifySignature(imported, allocator) catch {
        var bad = imported;
        bad.deinit(allocator);
        return .{ .record = try loadBundled(allocator), .source = .bundled };
    };
    if (sig_ok) {
        return .{ .record = imported, .source = .imported };
    }
    var bad = imported;
    bad.deinit(allocator);
    log.warn("imported trust record signature-invalid; falling back to bundled root", .{});
    return .{ .record = try loadBundled(allocator), .source = .bundled };
}

/// Decode + validate + verify the embedded pinned root. A failure here is a
/// BUILD bug (the embedded record must always be sound) — callers surface it.
pub fn loadBundled(allocator: Allocator) !TrustRecord {
    var r = try decode(allocator, bundledDefault());
    errdefer r.deinit(allocator);
    try validate(r);
    if (!try verifySignature(r, allocator)) return error.BadSignature;
    return r;
}

/// Import a user-supplied trust record from `path`: trust-gated against the
/// currently active record (imported store when present, else bundled root),
/// expiry- and rollback-checked, then written to the on-disk store
/// (`trust.keys.btr`) so it survives restarts without an app update.
/// Returns the imported record; caller owns it.
pub fn importFile(
    ctx: nostr_config.Context,
    allocator: Allocator,
    path: []const u8,
    now: i64,
) !TrustRecord {
    const data = std.Io.Dir.cwd().readFileAlloc(ctx.io, path, allocator, .limited(256 * 1024)) catch |err| {
        log.err("cannot read trust record '{s}': {}", .{ path, err });
        return err;
    };
    defer allocator.free(data);

    const active = try loadActive(ctx, allocator);
    defer active.record.deinit(allocator);
    const trusted = try trustedSignersOf(active.record, allocator);
    defer allocator.free(trusted);

    const imported = try importRecord(allocator, data, .{
        .trusted_signers = trusted,
        // Revocation floor: the active record's revoked list. Rotations minted
        // by `carl trust-gen` carry the cumulative set forward, so this stays
        // monotone across the chain; a hand-rolled record that drops a
        // previously revoked key cannot re-admit it either (the gate checks
        // the incoming record's keys against THIS floor).
        .previously_revoked = active.record.revoked,
        .now = now,
        .previous = active.record,
    });

    // Persist to the store. Best-effort mkdir, then direct write.
    const store = try storePath(ctx, allocator);
    defer allocator.free(store);
    const dir = try nostr_config.configDir(ctx, allocator);
    defer allocator.free(dir);
    std.Io.Dir.cwd().createDirPath(ctx.io, dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
    const wire = try encode(imported, allocator);
    defer allocator.free(wire);
    var file = try std.Io.Dir.cwd().createFile(ctx.io, store, .{ .truncate = true });
    defer file.close(ctx.io);
    try file.writeStreamingAll(ctx.io, wire);

    log.info("imported trust record from '{s}': epoch {d}, {d} key(s), stored at {s}", .{
        path, imported.key_epoch, imported.trust_keys.len, store,
    });
    return imported;
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;

fn makeKeyPair() !struct { sk: secp.SecretKey, pk: secp.PublicKey } {
    const sk = try secp.generateSecretKey();
    const pk = try secp.publicKeyFromSecret(sk);
    return .{ .sk = sk, .pk = pk };
}

fn makeRecord(
    allocator: Allocator,
    sk: secp.SecretKey,
    signer_pk: secp.PublicKey,
    extra_keys: []const secp.PublicKey,
    epoch: u64,
    published_at: i64,
) !TrustRecord {
    // Build the key list: signer first, then extras; sort by key bytes for
    // canonicality (validate requires sorted order).
    var all = try allocator.alloc(TrustKey, 1 + extra_keys.len);
    errdefer allocator.free(all);
    all[0] = .{ .key = signer_pk, .added_at = published_at - 1000 };
    for (extra_keys, 0..) |k, i| all[i + 1] = .{ .key = k, .added_at = published_at - 500 };
    std.sort.pdq(TrustKey, all, {}, struct {
        fn lt(_: void, a: TrustKey, b: TrustKey) bool {
            return std.mem.order(u8, &a.key, &b.key) == .lt;
        }
    }.lt);

    var r: TrustRecord = .{
        .version = TRUST_VERSION,
        .key_epoch = epoch,
        .published_at = published_at,
        .expires_at = published_at + 86400 * 365,
        .trust_keys = all,
        .revoked = try allocator.alloc(secp.PublicKey, 0),
        .signer = signer_pk,
        .signature = [_]u8{0} ** 64,
    };
    r.signature = try sign(r, allocator, sk);
    return r;
}

test "roundtrip: encode then decode preserves every field" {
    const kp = try makeKeyPair();
    const kp2 = try makeKeyPair();
    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{kp2.pk}, 7, 1_700_000_000);
    defer r.deinit(testing.allocator);

    const bytes = try encode(r, testing.allocator);
    defer testing.allocator.free(bytes);

    const back = try decode(testing.allocator, bytes);
    defer back.deinit(testing.allocator);

    try testing.expectEqual(r.version, back.version);
    try testing.expectEqual(r.key_epoch, back.key_epoch);
    try testing.expectEqual(r.published_at, back.published_at);
    try testing.expectEqual(r.expires_at, back.expires_at);
    try testing.expectEqual(r.signer, back.signer);
    try testing.expectEqual(r.signature, back.signature);
    try testing.expectEqual(r.trust_keys.len, back.trust_keys.len);
    for (r.trust_keys, back.trust_keys) |a, c| {
        try testing.expectEqualSlices(u8, &a.key, &c.key);
        try testing.expectEqual(a.added_at, c.added_at);
    }
    // Signature must still verify after the roundtrip.
    try testing.expect(try verifySignature(back, testing.allocator));
}

test "roundtrip: non-empty revoked list survives encode/decode + signature verifies" {
    // Regression: pkListToValue once borrowed a per-iteration loop copy, so
    // the encoder read dead stack memory whenever `revoked` was non-empty —
    // the signing digest and the wire bytes disagreed and imports failed
    // with BadSignature. Every prior record had an empty revoked list, so
    // the bug hid from the suite.
    const kp = try makeKeyPair();
    const revoked_kp = try makeKeyPair();
    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 3, 1_700_000_500);
    defer r.deinit(testing.allocator);
    r.revoked = try testing.allocator.alloc(secp.PublicKey, 1);
    r.revoked[0] = revoked_kp.pk;
    r.signature = try sign(r, testing.allocator, kp.sk);

    const bytes = try encode(r, testing.allocator);
    defer testing.allocator.free(bytes);
    const back = try decode(testing.allocator, bytes);
    defer back.deinit(testing.allocator);

    try testing.expectEqual(@as(usize, 1), back.revoked.len);
    try testing.expectEqualSlices(u8, &revoked_kp.pk, &back.revoked[0]);
    try testing.expect(try verifySignature(back, testing.allocator));
}

test "rejects: wrong domain tag" {
    const kp = try makeKeyPair();
    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 1, 1_700_000_000);
    defer r.deinit(testing.allocator);
    const bytes = try encode(r, testing.allocator);
    defer testing.allocator.free(bytes);

    var bad = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(bad);
    @memcpy(bad[0..4], "xxxx");
    try testing.expectError(error.BadDomainTag, decode(testing.allocator, bad));
}

test "rejects: keys out of canonical order" {
    const kp = try makeKeyPair();
    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 1, 1_700_000_000);
    defer r.deinit(testing.allocator);
    const bytes = try encode(r, testing.allocator);
    defer testing.allocator.free(bytes);

    // Rename one wire key in place (same byte length, invalid name): the
    // strict decoder must reject on key-set mismatch.
    var swapped = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(swapped);
    const needle = "9:key_epoch";
    const pos = std.mem.indexOf(u8, swapped, needle).?;
    @memcpy(swapped[pos .. pos + needle.len], "9:key_epokX");
    try testing.expectError(error.BadKeyOrder, decode(testing.allocator, swapped));
}

test "rejects: truncated bytes" {
    const kp = try makeKeyPair();
    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 1, 1_700_000_000);
    defer r.deinit(testing.allocator);
    const bytes = try encode(r, testing.allocator);
    defer testing.allocator.free(bytes);

    const truncated = bytes[0 .. bytes.len - 5];
    try testing.expectError(error.BadStructure, decode(testing.allocator, truncated));
}

test "rejects: unsorted trust_keys" {
    const kp1 = try makeKeyPair();
    const kp2 = try makeKeyPair();
    // Build with keys in DESCENDING order — validate must reject.
    var all = try testing.allocator.alloc(TrustKey, 2);
    defer testing.allocator.free(all);
    // Ensure kp1 > kp2 byte-wise so the "natural" order is wrong.
    if (std.mem.order(u8, &kp1.pk, &kp2.pk) == .lt) {
        all[0] = .{ .key = kp2.pk, .added_at = 1 };
        all[1] = .{ .key = kp1.pk, .added_at = 2 };
    } else {
        all[0] = .{ .key = kp1.pk, .added_at = 1 };
        all[1] = .{ .key = kp2.pk, .added_at = 2 };
    }
    const r: TrustRecord = .{
        .version = TRUST_VERSION,
        .key_epoch = 1,
        .published_at = 1_700_000_000,
        .expires_at = 1_800_000_000,
        .trust_keys = all,
        .revoked = &.{},
        .signer = kp1.pk,
        .signature = [_]u8{1} ** 64,
    };
    try testing.expectError(error.BadField, validate(r));
}

test "rejects: duplicate trust_keys" {
    const kp = try makeKeyPair();
    var all = try testing.allocator.alloc(TrustKey, 2);
    defer testing.allocator.free(all);
    all[0] = .{ .key = kp.pk, .added_at = 1 };
    all[1] = .{ .key = kp.pk, .added_at = 2 };
    const r: TrustRecord = .{
        .version = TRUST_VERSION,
        .key_epoch = 1,
        .published_at = 1_700_000_000,
        .expires_at = 1_800_000_000,
        .trust_keys = all,
        .revoked = &.{},
        .signer = kp.pk,
        .signature = [_]u8{1} ** 64,
    };
    try testing.expectError(error.BadField, validate(r));
}

test "rejects: revoked key also pinned" {
    const kp = try makeKeyPair();
    var all = try testing.allocator.alloc(TrustKey, 1);
    defer testing.allocator.free(all);
    all[0] = .{ .key = kp.pk, .added_at = 1 };
    var rv = try testing.allocator.alloc(secp.PublicKey, 1);
    defer testing.allocator.free(rv);
    rv[0] = kp.pk;
    const r: TrustRecord = .{
        .version = TRUST_VERSION,
        .key_epoch = 1,
        .published_at = 1_700_000_000,
        .expires_at = 1_800_000_000,
        .trust_keys = all,
        .revoked = rv,
        .signer = kp.pk,
        .signature = [_]u8{1} ** 64,
    };
    try testing.expectError(error.RevokedKey, validate(r));
}

test "rejects: zero trust key" {
    const kp = try makeKeyPair();
    var all = try testing.allocator.alloc(TrustKey, 1);
    defer testing.allocator.free(all);
    all[0] = .{ .key = [_]u8{0} ** 32, .added_at = 1 };
    const r: TrustRecord = .{
        .version = TRUST_VERSION,
        .key_epoch = 1,
        .published_at = 1_700_000_000,
        .expires_at = 1_800_000_000,
        .trust_keys = all,
        .revoked = &.{},
        .signer = kp.pk,
        .signature = [_]u8{1} ** 64,
    };
    try testing.expectError(error.ZeroTrustKey, validate(r));
}

test "rejects: expires_at <= published_at" {
    const kp = try makeKeyPair();
    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 1, 1_700_000_000);
    defer r.deinit(testing.allocator);
    r.expires_at = r.published_at; // mutate AFTER signing is fine — validate
    // is structural; signature check is separate.
    try testing.expectError(error.InvalidTimeRange, validate(r));
}

test "import: happy path (pinned signer, newer epoch+published_at)" {
    const kp_root = try makeKeyPair();
    const kp_op = try makeKeyPair();
    var root = try makeRecord(testing.allocator, kp_root.sk, kp_root.pk, &.{}, 1, 1_700_000_000);
    defer root.deinit(testing.allocator);
    // Operator record: still signed by the ROOT key (pinned signer), newer
    // epoch+published_at, and re-pinning an extra operator key.
    var op = try makeRecord(testing.allocator, kp_root.sk, kp_root.pk, &.{kp_op.pk}, 2, 1_700_000_100);
    defer op.deinit(testing.allocator);

    const wire = try encode(op, testing.allocator);
    defer testing.allocator.free(wire);

    const trusted = try trustedSignersOf(root, testing.allocator);
    defer testing.allocator.free(trusted);

    const imported = try importRecord(testing.allocator, wire, .{
        .trusted_signers = trusted,
        .now = 1_700_000_050,
        .previous = root,
    });
    defer imported.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 2), imported.key_epoch);
}

test "import: rejects unknown signer" {
    const kp_root = try makeKeyPair();
    const kp_stranger = try makeKeyPair();
    var root = try makeRecord(testing.allocator, kp_root.sk, kp_root.pk, &.{}, 1, 1_700_000_000);
    defer root.deinit(testing.allocator);
    // Stranger signs with their OWN key (not pinned by root).
    var st = try makeRecord(testing.allocator, kp_stranger.sk, kp_stranger.pk, &.{}, 2, 1_700_000_100);
    defer st.deinit(testing.allocator);

    const wire = try encode(st, testing.allocator);
    defer testing.allocator.free(wire);
    const trusted = try trustedSignersOf(root, testing.allocator);
    defer testing.allocator.free(trusted);

    try testing.expectError(error.UnknownSigner, importRecord(testing.allocator, wire, .{
        .trusted_signers = trusted,
        .now = 1_700_000_050,
        .previous = root,
    }));
}

test "import: rejects epoch regression" {
    const kp = try makeKeyPair();
    var cur = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 5, 1_700_000_000);
    defer cur.deinit(testing.allocator);
    // Old record: LOWER epoch, signed by the same (pinned) key.
    var old = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 4, 1_700_000_200);
    defer old.deinit(testing.allocator);

    const wire = try encode(old, testing.allocator);
    defer testing.allocator.free(wire);
    const trusted = try trustedSignersOf(cur, testing.allocator);
    defer testing.allocator.free(trusted);

    try testing.expectError(error.Regression, importRecord(testing.allocator, wire, .{
        .trusted_signers = trusted,
        .now = 1_700_000_050,
        .previous = cur,
    }));
}

test "import: rejects published_at regression (epoch alone is not enough)" {
    const kp = try makeKeyPair();
    var cur = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 5, 1_700_000_500);
    defer cur.deinit(testing.allocator);
    // Higher epoch but OLDER published_at — still a regression.
    var odd = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 6, 1_700_000_400);
    defer odd.deinit(testing.allocator);

    const wire = try encode(odd, testing.allocator);
    defer testing.allocator.free(wire);
    const trusted = try trustedSignersOf(cur, testing.allocator);
    defer testing.allocator.free(trusted);

    try testing.expectError(error.Regression, importRecord(testing.allocator, wire, .{
        .trusted_signers = trusted,
        .now = 1_700_000_050,
        .previous = cur,
    }));
}

test "import: rejects revoked key reappearing" {
    const kp_a = try makeKeyPair();
    const kp_b = try makeKeyPair();
    var root = try makeRecord(testing.allocator, kp_a.sk, kp_a.pk, &.{}, 1, 1_700_000_000);
    defer root.deinit(testing.allocator);
    // Rotation that revokes B.
    var rot = try makeRecord(testing.allocator, kp_a.sk, kp_a.pk, &.{}, 2, 1_700_000_100);
    defer rot.deinit(testing.allocator);
    rot.revoked = try testing.allocator.dupe(secp.PublicKey, &.{kp_b.pk});

    const previously_revoked = try mergeRevoked(testing.allocator, &.{}, rot);
    defer testing.allocator.free(previously_revoked);

    // New record tries to re-pin B (signed by A, who is still pinned).
    var revival = try makeRecord(testing.allocator, kp_a.sk, kp_a.pk, &.{kp_b.pk}, 3, 1_700_000_200);
    defer revival.deinit(testing.allocator);

    const wire = try encode(revival, testing.allocator);
    defer testing.allocator.free(wire);
    const trusted = try trustedSignersOf(root, testing.allocator);
    defer testing.allocator.free(trusted);

    try testing.expectError(error.RevokedKey, importRecord(testing.allocator, wire, .{
        .trusted_signers = trusted,
        .previously_revoked = previously_revoked,
        .now = 1_700_000_050,
        .previous = rot,
    }));
}

test "import: rejects expired record" {
    const kp = try makeKeyPair();
    // published low enough that expires (1.6e9) > published stays valid,
    // but expires <= now (1.7e9) trips the expiry gate.
    var r2 = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 2, 1_500_000_000);
    defer r2.deinit(testing.allocator);
    r2.expires_at = 1_600_000_000;
    // Re-sign: expires_at is part of the signing bytes, so the mutation
    // must be followed by a fresh signature or the sig gate would fire
    // before the expiry gate.
    r2.signature = try sign(r2, testing.allocator, kp.sk);
    const wire2 = try encode(r2, testing.allocator);
    defer testing.allocator.free(wire2);
    const trusted2 = try trustedSignersOf(r2, testing.allocator);
    defer testing.allocator.free(trusted2);

    try testing.expectError(error.Expired, importRecord(testing.allocator, wire2, .{
        .trusted_signers = trusted2,
        .now = 1_700_000_000,
        .previous = null,
    }));
}

test "import: rejects tampered signature" {
    const kp = try makeKeyPair();
    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 1, 1_700_000_000);
    defer r.deinit(testing.allocator);
    const wire = try encode(r, testing.allocator);
    defer testing.allocator.free(wire);

    var tampered = try testing.allocator.dupe(u8, wire);
    defer testing.allocator.free(tampered);
    // Flip a bit inside the hex signature: locate the 64-char hex run after
    // the "9:signature" wire key and flip its last char.
    const marker = "9:signature64:";
    const pos = std.mem.indexOf(u8, tampered, marker).?;
    tampered[pos + marker.len + 63] = if (tampered[pos + marker.len + 63] == 'a') 'b' else 'a';

    const trusted = try trustedSignersOf(r, testing.allocator);
    defer testing.allocator.free(trusted);
    try testing.expectError(error.BadSignature, importRecord(testing.allocator, tampered, .{
        .trusted_signers = trusted,
        .now = 1_700_000_050,
        .previous = null,
    }));
}

test "signing bytes exclude the signature (sig never covers itself)" {
    const kp = try makeKeyPair();
    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 1, 1_700_000_000);
    defer r.deinit(testing.allocator);

    const d1 = try signingDigest(r, testing.allocator);
    // Re-encode with a DIFFERENT signature value: the signing digest must
    // not change (the signature key is excluded from signing bytes).
    var r2 = r;
    r2.signature = [_]u8{0xff} ** 64;
    const d2 = try signingDigest(r2, testing.allocator);
    try testing.expectEqualSlices(u8, &d1, &d2);

    // ...but the WIRE bytes must differ (signature is included there).
    const w1 = try canonicalBytes(r, testing.allocator);
    defer testing.allocator.free(w1);
    const w2 = try canonicalBytes(r2, testing.allocator);
    defer testing.allocator.free(w2);
    try testing.expect(!std.mem.eql(u8, w1, w2));
}

test "mergeRevoked: monotone, deduped" {
    const kp = try makeKeyPair();
    var prev = try testing.allocator.alloc(secp.PublicKey, 1);
    defer testing.allocator.free(prev);
    prev[0] = kp.pk;

    var r = try makeRecord(testing.allocator, kp.sk, kp.pk, &.{}, 1, 1_700_000_000);
    defer r.deinit(testing.allocator);
    r.revoked = try testing.allocator.dupe(secp.PublicKey, &.{kp.pk}); // dupe of existing

    const merged = try mergeRevoked(testing.allocator, prev, r);
    defer testing.allocator.free(merged);
    try testing.expectEqual(@as(usize, 1), merged.len); // no duplicate added
}
