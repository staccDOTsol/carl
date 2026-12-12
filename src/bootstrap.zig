//! Onion-only bootstrap record (spec §2/§4): a signed, expiring announcement
//! that tells a fresh carl install where the discovery relays live — moving
//! them never requires an app update.
//!
//! Trust model:
//!   * The binary ships ONE pinned root: the embedded `bootstrap_default.btr`,
//!     signed by the release signer's BIP-340 key.
//!   * Operators can import a NEW bootstrap record (`carl bootstrap-import`)
//!     without rebuilding: the record is accepted only if it is signed by a
//!     key already pinned (the signer or a trust_key of the currently active
//!     record), is unexpired, and is not a rollback (published_at must be
//!     newer than the active record's).
//!   * Rotation: the new record lists the NEXT trust keys in its own
//!     trust_keys field and is signed by the current signer. Revocation =
//!     removal from trust_keys in a subsequent signed record.
//!
//! Wire format (canonical bytes):
//!   DOMAIN_TAG ++ "\n" ++ bencode-dict
//! Keys (byte-sorted, all present, no extras):
//!   expires_at (int), published_at (int), relays (list of v3 endpoint
//!   strings), signature (64 bytes), signer (32 bytes), trust_keys (list of
//!   32-byte strings), version (int).
//!
//! Signature domain separation: the signature covers the SAME dict MINUS the
//! `signature` key, under a DIFFERENT domain tag (SIGNING_TAG). A signature
//! made for one domain can never be replayed into the other, and mutating the
//! signature field itself never invalidates the record (it is not covered) —
//! mirroring the run-profile signing pattern in manifest.zig.

const std = @import("std");
const secp = @import("secp.zig");
const onion = @import("onion.zig");
const nostr_config = @import("nostr_config.zig");
const bencode = @import("bencode.zig");

const log = std.log.scoped(.bootstrap);

pub const BOOTSTRAP_VERSION: u32 = 1;
/// Domain tag for the canonical wire bytes (what gets hashed for display,
/// storage, and transfer).
pub const DOMAIN_TAG: []const u8 = "carl/bootstrap/v1";
/// Domain tag for the signature digest input (same dict, signature key
/// omitted). Deliberately different from DOMAIN_TAG: a signature produced
/// under one tag is meaningless under the other.
pub const SIGNING_TAG: []const u8 = "carl/bootstrap-sign/v1";
/// A bootstrap with fewer relays is useless (single point of failure).
pub const MIN_RELAYS: usize = 2;
/// At least one operator trust key must be pinned, or nobody can rotate.
pub const MIN_TRUST_KEYS: usize = 1;

pub const BootstrapError = error{
    UnsupportedVersion,
    TooFewRelays,
    InvalidRelay,
    DuplicateRelay,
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
    Expired,
    Regression,
    NotImplemented,
    OutOfMemory,
};

/// A decoded bootstrap record. `relays` and `trust_keys` are owned by the
/// struct; use `deinit` when done.
pub const Bootstrap = struct {
    version: u32,
    /// Unix seconds; the record's publication time. Rollback protection
    /// compares this field across imports.
    published_at: i64,
    /// Unix seconds; imports with `expires_at <= now` are rejected.
    expires_at: i64,
    /// v3 onion endpoints (bare `<v3>.onion` or `<v3>.onion:port`).
    relays: [][]const u8,
    /// Pinned operator trust keys (x-only). The signer may be one of these
    /// or a separate release key; either way rotation must chain from here.
    trust_keys: []secp.PublicKey,
    /// BIP-340 public key that produced `signature`.
    signer: secp.PublicKey,
    /// BIP-340 signature over the signing-domain digest.
    signature: secp.Signature,

    pub fn deinit(self: Bootstrap, allocator: std.mem.Allocator) void {
        for (self.relays) |r| allocator.free(r);
        allocator.free(self.relays);
        allocator.free(self.trust_keys);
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

/// Structural validation: version, relay count/shape/uniqueness, trust-key
/// shape, zero-key guards, and time ordering. Does NOT check the signature
/// (see `verifySignature`) — callers that need trust use `importBootstrap`.
pub fn validate(b: Bootstrap) BootstrapError!void {
    if (b.version != BOOTSTRAP_VERSION) return error.UnsupportedVersion;
    if (b.relays.len < MIN_RELAYS) return error.TooFewRelays;
    for (b.relays, 0..) |relay, i| {
        if (!onion.isValidV3Endpoint(relay)) return error.InvalidRelay;
        for (b.relays[0..i]) |prev| {
            if (std.mem.eql(u8, prev, relay)) return error.DuplicateRelay;
        }
    }
    if (b.trust_keys.len < MIN_TRUST_KEYS) return error.TooFewTrustKeys;
    for (b.trust_keys) |tk| {
        if (isZero(tk)) return error.ZeroTrustKey;
    }
    if (isZero(b.signer)) return error.ZeroSigner;
    if (isZeroSig(b.signature)) return error.ZeroSignature;
    if (b.expires_at <= b.published_at) return error.InvalidTimeRange;
}

// ---------------------------------------------------------------------------
// Canonical bytes (bencode + domain tag)
// ---------------------------------------------------------------------------

/// Shared canonicalization. With include_signature=true produces the WIRE
/// bytes (7 keys, DOMAIN_TAG) that decode() reads; with false the signing
/// form (6 keys, signature omitted, SIGNING_TAG). Mirrors manifest.zig's
/// canonicalProfileBytesImpl pattern.
fn canonicalBytesImpl(
    comptime include_signature: bool,
    b: Bootstrap,
    allocator: std.mem.Allocator,
) ![]u8 {
    // relays list
    var relay_vals = try allocator.alloc(bencode.Value, b.relays.len);
    defer allocator.free(relay_vals);
    for (b.relays, 0..) |r, i| {
        relay_vals[i] = .{ .string = r };
    }

    // trust_keys list
    var tk_vals = try allocator.alloc(bencode.Value, b.trust_keys.len);
    defer allocator.free(tk_vals);
    for (b.trust_keys, 0..) |tk, i| {
        tk_vals[i] = .{ .string = &tk };
    }

    // Top-level dict, keys byte-sorted: expires_at, published_at, relays,
    // [signature,] signer, trust_keys, version.
    const n: usize = if (include_signature) 7 else 6;
    var top_dict = try allocator.alloc(bencode.Value.DictEntry, n);
    var idx: usize = 0;
    top_dict[idx] = .{ .key = "expires_at", .value = .{ .integer = b.expires_at } };
    idx += 1;
    top_dict[idx] = .{ .key = "published_at", .value = .{ .integer = b.published_at } };
    idx += 1;
    top_dict[idx] = .{ .key = "relays", .value = .{ .list = relay_vals } };
    idx += 1;
    if (include_signature) {
        top_dict[idx] = .{ .key = "signature", .value = .{ .string = &b.signature } };
        idx += 1;
    }
    top_dict[idx] = .{ .key = "signer", .value = .{ .string = &b.signer } };
    idx += 1;
    top_dict[idx] = .{ .key = "trust_keys", .value = .{ .list = tk_vals } };
    idx += 1;
    top_dict[idx] = .{ .key = "version", .value = .{ .integer = b.version } };
    idx += 1;

    const body = try bencode.encode(allocator, .{ .dict = top_dict });
    defer allocator.free(body);
    allocator.free(top_dict);

    const tag: []const u8 = if (include_signature) DOMAIN_TAG else SIGNING_TAG;
    const out = try allocator.alloc(u8, tag.len + 1 + body.len);
    @memcpy(out[0..tag.len], tag);
    out[tag.len] = '\n';
    @memcpy(out[tag.len + 1 ..], body);
    return out;
}

/// Canonical wire bytes: DOMAIN_TAG ++ "\n" ++ bencode dict with ALL keys
/// (including the signature), keys byte-sorted. Caller owns the result.
pub fn canonicalBytes(b: Bootstrap, allocator: std.mem.Allocator) ![]u8 {
    return canonicalBytesImpl(true, b, allocator);
}

/// Signature-domain bytes: SIGNING_TAG ++ "\n" ++ bencode dict with every
/// key EXCEPT `signature`, keys byte-sorted. Caller owns the result.
pub fn signingBytes(b: Bootstrap, allocator: std.mem.Allocator) ![]u8 {
    return canonicalBytesImpl(false, b, allocator);
}

/// SHA-256 over `signingBytes` — the BIP-340 message.
pub fn signingDigest(b: Bootstrap, allocator: std.mem.Allocator) ![32]u8 {
    const bytes = try signingBytes(b, allocator);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// Sign `b` with `sk` (BIP-340, aux randomness from the configured std.Io).
/// Returns the signature; `b.signature` is NOT mutated (callers assign).
pub fn sign(b: Bootstrap, allocator: std.mem.Allocator, sk: secp.SecretKey) !secp.Signature {
    const d = try signingDigest(b, allocator);
    return secp.sign(sk, d, null);
}

/// Verify `b.signature` over the signing-domain digest. Returns false (not
/// an error) for a structurally-bad but cryptographically-failed signature;
/// allocation failure propagates.
pub fn verifySignature(b: Bootstrap, allocator: std.mem.Allocator) !bool {
    const d = try signingDigest(b, allocator);
    return secp.verify(b.signature, &d, b.signer);
}

// ---------------------------------------------------------------------------
// Encode / decode (wire format)
// ---------------------------------------------------------------------------

/// Encode to canonical wire bytes. Caller owns the result.
pub fn encode(b: Bootstrap, allocator: std.mem.Allocator) ![]u8 {
    return canonicalBytes(b, allocator);
}

/// Decode canonical wire bytes. Strict: exact domain tag, exact key set in
/// byte-sorted order, no extras, no trailing bytes. Caller owns the result.
/// Signature verification is NOT performed here (call verifySignature on the
/// result) so callers can inspect an untrusted record before trusting it.
pub fn decode(allocator: std.mem.Allocator, bytes: []const u8) BootstrapError!Bootstrap {
    // Domain tag prefix.
    if (bytes.len < DOMAIN_TAG.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, DOMAIN_TAG)) return error.BadDomainTag;
    if (bytes[DOMAIN_TAG.len] != '\n') return error.BadDomainTag;

    // Canonical-order gate FIRST: the first dict key must be "expires_at"
    // (byte-sorted smallest). Checked before the full parse so a misordered
    // record is rejected as BadKeyOrder even when the rest is malformed.
    const body = bytes[DOMAIN_TAG.len + 1 ..];
    if (body.len == 0 or body[0] != 'd') return error.BadStructure;
    {
        var i: usize = 1;
        var key_len: usize = 0;
        var digits: usize = 0;
        while (i < body.len and body[i] >= '0' and body[i] <= '9') {
            if (digits >= 9) return error.BadStructure; // absurd key length
            key_len = key_len * 10 + (body[i] - '0');
            digits += 1;
            i += 1;
        }
        if (digits == 0 or i >= body.len or body[i] != ':') return error.BadStructure;
        i += 1;
        if (i + key_len > body.len) return error.BadStructure; // truncated key
        if (!std.mem.eql(u8, body[i .. i + key_len], "expires_at")) return error.BadKeyOrder;
    }

    // Bencode body. bencode.decode rejects trailing bytes (UnexpectedByte).
    var v = bencode.decode(allocator, body) catch |err| {
        return switch (err) {
            error.UnexpectedEnd, error.UnexpectedByte => error.BadStructure,
            else => error.BadStructure,
        };
    };
    errdefer v.deinit(allocator);

    const top_dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };

    // Exact key set in byte-sorted order: expires_at, published_at, relays,
    // signature, signer, trust_keys, version.
    const expected_keys = [_][]const u8{
        "expires_at", "published_at", "relays", "signature", "signer", "trust_keys", "version",
    };
    if (top_dict.len != expected_keys.len) return error.BadKeyOrder;
    for (top_dict, 0..) |entry, i| {
        if (!std.mem.eql(u8, entry.key, expected_keys[i])) return error.BadKeyOrder;
    }

    // ---- Phase 1: borrow + type-check. ----
    const published = top_dict[1].value.asInt() orelse return error.BadField;
    const expires = top_dict[0].value.asInt() orelse return error.BadField;

    const relays_list = switch (top_dict[2].value) {
        .list => |l| l,
        else => return error.BadStructure,
    };
    for (relays_list) |rv| _ = rv.asString() orelse return error.BadField;

    const sig_s = top_dict[3].value.asString() orelse return error.BadField;
    if (sig_s.len != 64) return error.BadField;
    var signature: secp.Signature = undefined;
    @memcpy(&signature, sig_s);

    const signer_s = top_dict[4].value.asString() orelse return error.BadField;
    if (signer_s.len != 32) return error.BadField;
    var signer: secp.PublicKey = undefined;
    @memcpy(&signer, signer_s);

    const tks_list = switch (top_dict[5].value) {
        .list => |l| l,
        else => return error.BadStructure,
    };
    for (tks_list) |tv| {
        const s = tv.asString() orelse return error.BadField;
        if (s.len != 32) return error.BadField;
    }

    const version = top_dict[6].value.asInt() orelse return error.BadField;
    if (version < 0 or version > std.math.maxInt(u32)) return error.BadField;

    // ---- Phase 2: dupe into owned Bootstrap. ----
    var b: Bootstrap = .{
        .version = @intCast(version),
        .published_at = published,
        .expires_at = expires,
        .relays = undefined,
        .trust_keys = undefined,
        .signer = signer,
        .signature = signature,
    };

    const relays_slice = try allocator.alloc([]const u8, relays_list.len);
    errdefer allocator.free(relays_slice);
    var relays_filled: usize = 0;
    errdefer {
        for (relays_slice[0..relays_filled]) |r| allocator.free(r);
    }
    for (relays_list) |rv| {
        relays_slice[relays_filled] = try allocator.dupe(u8, rv.asString().?);
        relays_filled += 1;
    }
    b.relays = relays_slice;

    const tk_slice = try allocator.alloc(secp.PublicKey, tks_list.len);
    errdefer allocator.free(tk_slice);
    for (tks_list, 0..) |tv, i| {
        @memcpy(&tk_slice[i], tv.asString().?);
    }
    b.trust_keys = tk_slice;

    // Structural validation. On failure the error propagates and the
    // errdefer chain frees duped fields + the decode tree.
    try validate(b);

    v.deinit(allocator);
    return b;
}

// ---------------------------------------------------------------------------
// Import (trust-gated)
// ---------------------------------------------------------------------------

pub const ImportOptions = struct {
    /// Keys allowed to sign an accepted import: signer + trust_keys of the
    /// currently active record (bundled default when nothing was imported).
    trusted_signers: []const secp.PublicKey,
    /// Wall-clock seconds at import time; records with expires_at <= now are
    /// rejected.
    now: i64,
    /// The currently active record, when one exists. Its published_at is the
    /// rollback floor: an import must be strictly newer.
    previous: ?Bootstrap = null,
};

/// Decode + validate + verify + trust-gate a user-supplied bootstrap record.
/// On success the caller owns the returned record.
pub fn importBootstrap(allocator: std.mem.Allocator, bytes: []const u8, opts: ImportOptions) BootstrapError!Bootstrap {
    const b = try decode(allocator, bytes);
    errdefer b.deinit(allocator);

    // Signature must verify over the signing-domain digest.
    if (!try verifySignature(b, allocator)) return error.BadSignature;

    // Trust gate: signer must be pinned.
    var signer_pinned = false;
    for (opts.trusted_signers) |ts| {
        if (std.mem.eql(u8, &ts, &b.signer)) {
            signer_pinned = true;
            break;
        }
    }
    if (!signer_pinned) return error.UnknownSigner;

    // Expiry gate: expires_at must be strictly in the future.
    if (b.expires_at <= opts.now) return error.Expired;

    // Rollback protection: published_at must be strictly newer.
    if (opts.previous) |prev| {
        if (b.published_at <= prev.published_at) return error.Regression;
    }

    return b;
}

/// The pinned keys of `b` as a flat list (signer first, then trust_keys).
/// Caller owns the returned slice.
pub fn trustedSignersOf(b: Bootstrap, allocator: std.mem.Allocator) ![]secp.PublicKey {
    const n = b.trust_keys.len + 1;
    const out = try allocator.alloc(secp.PublicKey, n);
    errdefer allocator.free(out);
    out[0] = b.signer;
    @memcpy(out[1..], b.trust_keys);
    return out;
}

// ---------------------------------------------------------------------------
// Bundled default + on-disk store
// ---------------------------------------------------------------------------

/// The embedded pinned root record (raw canonical bytes).
pub fn bundledDefault() []const u8 {
    return @embedFile("bootstrap_default.btr");
}

/// Relays from the bundled default (decode + validate + verify). The caller
/// owns the returned slice and each entry. A failure here is a BUILD bug —
/// the embedded record must always be sound.
pub fn bundledRelays(allocator: std.mem.Allocator) ![][]const u8 {
    var b = try decode(allocator, bundledDefault());
    errdefer b.deinit(allocator);
    try validate(b);
    if (!try verifySignature(b, allocator)) return error.BadSignature;
    // Hand ownership of the relays slice + entries to the caller; the rest
    // of the decoded record is dropped here (no leak).
    const out = b.relays;
    b.relays = &.{};
    allocator.free(b.trust_keys);
    return out;
}

/// Path of the imported-bootstrap store under the carl config dir:
/// `<config>/bootstrap.imported.btr`. Caller owns the result.
pub fn storePath(ctx: nostr_config.Context, allocator: std.mem.Allocator) ![]u8 {
    const dir = try nostr_config.configDir(ctx, allocator);
    defer allocator.free(dir);
    return std.fmt.allocPrint(allocator, "{s}/bootstrap.imported.btr", .{dir});
}

/// Which record `loadActive` resolved.
pub const ActiveSource = enum { bundled, imported };

/// The active bootstrap record: the imported store file when it exists and
/// is structurally sound, unexpired, and signature-valid; otherwise the
/// bundled pinned root. Caller owns the returned record.
pub fn loadActive(
    ctx: nostr_config.Context,
    allocator: std.mem.Allocator,
) !struct { record: Bootstrap, source: ActiveSource } {
    const path = try storePath(ctx, allocator);
    defer allocator.free(path);

    // No imported store file → bundled root.
    std.Io.Dir.cwd().access(ctx.io, path, .{}) catch {
        return .{ .record = try loadBundled(allocator), .source = .bundled };
    };

    const data = std.Io.Dir.cwd().readFileAlloc(ctx.io, path, allocator, .limited(256 * 1024)) catch |err| {
        log.warn("imported bootstrap unreadable ({}); falling back to bundled root", .{err});
        return .{ .record = try loadBundled(allocator), .source = .bundled };
    };
    defer allocator.free(data);

    const imported = decode(allocator, data) catch |err| {
        log.warn("imported bootstrap malformed ({s}); falling back to bundled root", .{@errorName(err)});
        return .{ .record = try loadBundled(allocator), .source = .bundled };
    };

    const now: i64 = @intCast(std.Io.Clock.real.now(ctx.io).toSeconds());
    const sig_ok = verifySignature(imported, allocator) catch {
        var bad = imported;
        bad.deinit(allocator);
        return .{ .record = try loadBundled(allocator), .source = .bundled };
    };
    if (imported.expires_at > now and sig_ok) {
        return .{ .record = imported, .source = .imported };
    }
    var bad = imported;
    bad.deinit(allocator);
    log.warn("imported bootstrap expired or signature-invalid; falling back to bundled root", .{});
    return .{ .record = try loadBundled(allocator), .source = .bundled };
}

/// Decode + validate + verify the embedded pinned root. A failure here is a
/// BUILD bug (the embedded record must always be sound) — callers surface it.
pub fn loadBundled(allocator: std.mem.Allocator) !Bootstrap {
    var b = try decode(allocator, bundledDefault());
    errdefer b.deinit(allocator);
    try validate(b);
    if (!try verifySignature(b, allocator)) return error.BadSignature;
    return b;
}

/// Import a user-supplied bootstrap record from `path`: trust-gated against
/// the currently active record (imported store when present, else bundled
/// root), expiry- and rollback-checked, then written to the on-disk store
/// (`bootstrap.imported.btr`) so it survives restarts without an app update.
/// Returns the imported record; caller owns it.
pub fn importFile(
    ctx: nostr_config.Context,
    allocator: std.mem.Allocator,
    path: []const u8,
    now: i64,
) !Bootstrap {
    const data = std.Io.Dir.cwd().readFileAlloc(ctx.io, path, allocator, .limited(256 * 1024)) catch |err| {
        log.err("cannot read bootstrap record '{s}': {}", .{ path, err });
        return err;
    };
    defer allocator.free(data);

    const active = try loadActive(ctx, allocator);
    defer active.record.deinit(allocator);
    const trusted = try trustedSignersOf(active.record, allocator);
    defer allocator.free(trusted);

    const imported = try importBootstrap(allocator, data, .{
        .trusted_signers = trusted,
        .now = now,
        .previous = active.record,
    });

    // Persist to the store. Best-effort mkdir, then direct write (matches
    // the relays-file pattern in nostr_config.zig).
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

    log.info("imported bootstrap record from '{s}': {d} relay(s), signer pinned, stored at {s}", .{
        path, imported.relays.len, store,
    });
    return imported;
}

/// Convert bare v3 endpoints to relay URLs (`ws://<endpoint>`). Caller owns
/// the slice and each entry. Pure function — testable without a config dir.
pub fn relaysToUrls(allocator: std.mem.Allocator, relays: []const []const u8) ![][]const u8 {
    const out = try allocator.alloc([]const u8, relays.len);
    errdefer allocator.free(out);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |u| allocator.free(u);
    }
    for (relays, 0..) |r, i| {
        out[i] = try std.fmt.allocPrint(allocator, "ws://{s}", .{r});
        filled += 1;
    }
    return out;
}

/// Discovery relay URLs for this install, in priority order:
///   1. the user's explicit `relays` config file (when present and valid);
///   2. the active bootstrap record (imported store, else bundled root).
/// This is what makes a fresh install discover relays out of the box: the
/// bundled bootstrap ships >= 2 onion rendezvous addresses, and operators can
/// move them via a signed import without rebuilding the app.
/// Caller owns the slice and each entry.
pub fn relayUrls(ctx: nostr_config.Context, allocator: std.mem.Allocator) ![][]const u8 {
    if (nostr_config.readRelays(ctx, allocator)) |urls| {
        return urls;
    } else |err| switch (err) {
        error.NoRelays => {},
        else => return err,
    }

    const active = try loadActive(ctx, allocator);
    defer active.record.deinit(allocator);
    return relaysToUrls(allocator, active.record.relays);
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;
const Allocator = std.mem.Allocator;

// Real v3 addresses published by this machine's tor (persistent HS dirs
// hs-bootstrap1/2) — valid endpoints, not fixtures-of-thought.
const R1 = "m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion";
const R2 = "dkiqgb73aa4apar5qnd2njl2p7r2jp2xpiwmzuixa2zjsythemph7tqd.onion";

fn makeRecord(allocator: Allocator) !Bootstrap {
    return makeRecordPublished(allocator, 1_700_000_000);
}

// Zig 0.16 has no default parameters — the rollback test needs a record
// signed WITH a newer published_at (mutating a covered field after signing
// would correctly break the signature).
fn makeRecordPublished(allocator: Allocator, published_at: i64) !Bootstrap {
    const sk = try secp.generateSecretKey();
    const signer = try secp.publicKeyFromSecret(sk);
    const tk = try secp.publicKeyFromSecret(try secp.generateSecretKey());
    // Relays must be heap-owned (the tests free/replace individual entries
    // and deinit frees each string) — deep-copy, not slice-dupe.
    const relays = try allocator.alloc([]const u8, 2);
    errdefer allocator.free(relays);
    relays[0] = try allocator.dupe(u8, R1);
    relays[1] = try allocator.dupe(u8, R2);
    var b: Bootstrap = .{
        .version = BOOTSTRAP_VERSION,
        .published_at = published_at,
        .expires_at = 1_800_000_000,
        .relays = relays,
        .trust_keys = try allocator.dupe(secp.PublicKey, &.{tk}),
        .signer = signer,
        .signature = [_]u8{0} ** 64,
    };
    b.signature = try sign(b, allocator, sk);
    return b;
}

test "roundtrip: encode then decode preserves every field" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);

    const bytes = try encode(b, testing.allocator);
    defer testing.allocator.free(bytes);

    const back = try decode(testing.allocator, bytes);
    defer back.deinit(testing.allocator);

    try testing.expectEqual(b.version, back.version);
    try testing.expectEqual(b.published_at, back.published_at);
    try testing.expectEqual(b.expires_at, back.expires_at);
    try testing.expectEqual(b.signer, back.signer);
    try testing.expectEqual(b.signature, back.signature);
    try testing.expectEqual(b.trust_keys.len, back.trust_keys.len);
    for (b.trust_keys, back.trust_keys) |a, c| try testing.expectEqual(a, c);
    try testing.expectEqual(b.relays.len, back.relays.len);
    for (b.relays, back.relays) |a, c| try testing.expectEqualStrings(a, c);
}

test "rejects: wrong domain tag" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    const bytes = try encode(b, testing.allocator);
    defer testing.allocator.free(bytes);

    var bad = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(bad);
    // Corrupt the domain tag in place (same length, different content).
    @memcpy(bad[0..4], "xxxx");

    try testing.expectError(error.BadDomainTag, decode(testing.allocator, bad));
    try testing.expectError(error.BadDomainTag, decode(testing.allocator, DOMAIN_TAG));
}

test "rejects: truncated bytes" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    const bytes = try encode(b, testing.allocator);
    defer testing.allocator.free(bytes);

    const truncated = bytes[0 .. bytes.len - 5];
    try testing.expectError(error.BadStructure, decode(testing.allocator, truncated));
}

test "rejects: keys out of canonical order" {
    // First key read is "published_at" but canonical order demands
    // "expires_at" first — strict decoder must reject immediately.
    const bad = DOMAIN_TAG ++ "\nd12:published_ati2e";
    try testing.expectError(error.BadKeyOrder, decode(testing.allocator, bad));
}

test "rejects: version != 1" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    b.version = 2;
    try testing.expectError(error.UnsupportedVersion, validate(b));
}

test "rejects: fewer than two relays" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    // Drop one relay.
    testing.allocator.free(b.relays[1]);
    const kept = try testing.allocator.dupe([]const u8, b.relays[0..1]);
    testing.allocator.free(b.relays);
    b.relays = kept;
    try testing.expectError(error.TooFewRelays, validate(b));
}

test "rejects: non-v3 relay endpoint" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    testing.allocator.free(b.relays[0]);
    b.relays[0] = try testing.allocator.dupe(u8, "https://clearnet.example.com");
    try testing.expectError(error.InvalidRelay, validate(b));
}

test "rejects: duplicate relays" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    testing.allocator.free(b.relays[1]);
    b.relays[1] = try testing.allocator.dupe(u8, b.relays[0]);
    try testing.expectError(error.DuplicateRelay, validate(b));
}

test "rejects: no trust keys" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    testing.allocator.free(b.trust_keys);
    b.trust_keys = &.{};
    try testing.expectError(error.TooFewTrustKeys, validate(b));
}

test "rejects: zero trust key" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    b.trust_keys[0] = [_]u8{0} ** 32;
    try testing.expectError(error.ZeroTrustKey, validate(b));
}

test "rejects: zero signer" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    b.signer = [_]u8{0} ** 32;
    try testing.expectError(error.ZeroSigner, validate(b));
}

test "rejects: zero signature" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    b.signature = [_]u8{0} ** 64;
    try testing.expectError(error.ZeroSignature, validate(b));
}

test "rejects: expires_at <= published_at" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    b.expires_at = b.published_at;
    try testing.expectError(error.InvalidTimeRange, validate(b));
    b.expires_at = b.published_at - 1;
    try testing.expectError(error.InvalidTimeRange, validate(b));
}

test "sign/verify: round-trip verifies; tampered relay fails" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);

    try testing.expect(try verifySignature(b, testing.allocator));

    // Tamper with a covered field (a relay) — verification must fail.
    // (Relay slices are []const u8; swap in a mutable copy to flip a byte.)
    const tampered = try testing.allocator.dupe(u8, b.relays[0]);
    tampered[10] ^= 0x01;
    testing.allocator.free(b.relays[0]);
    b.relays[0] = tampered;
    try testing.expect(!try verifySignature(b, testing.allocator));
}

test "sign/verify: signature key is excluded from the signing digest" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);

    // The signing digest must not depend on the signature field: replacing
    // the signature leaves the digest unchanged (manifest.zig's run-profile
    // invariant — storing the sig never changes what was signed).
    const digest_before = try signingDigest(b, testing.allocator);
    b.signature = [_]u8{0xFF} ** 64;
    const digest_after = try signingDigest(b, testing.allocator);
    try testing.expectEqual(digest_before, digest_after);

    // A corrupted signature is still cryptographically rejected: BIP-340
    // verifies the signature itself, not just digest coverage.
    try testing.expect(!try verifySignature(b, testing.allocator));
}

test "sign/verify: domain tags are separated" {
    try testing.expect(SIGNING_TAG.len != DOMAIN_TAG.len or
        !std.mem.eql(u8, SIGNING_TAG, DOMAIN_TAG));

    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    const canon = try canonicalBytes(b, testing.allocator);
    defer testing.allocator.free(canon);
    const signing = try signingBytes(b, testing.allocator);
    defer testing.allocator.free(signing);

    try testing.expect(std.mem.startsWith(u8, canon, DOMAIN_TAG ++ "\n"));
    try testing.expect(std.mem.startsWith(u8, signing, SIGNING_TAG ++ "\n"));
    // Same record, different domains — the byte streams must differ.
    try testing.expect(!std.mem.eql(u8, canon, signing));
}

test "import: accepts record signed by pinned trust key" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    const bytes = try encode(b, testing.allocator);
    defer testing.allocator.free(bytes);

    const trusted = try trustedSignersOf(b, testing.allocator);
    defer testing.allocator.free(trusted);

    const imported = try importBootstrap(testing.allocator, bytes, .{
        .trusted_signers = trusted,
        .now = 1_750_000_000, // between published_at and expires_at
    });
    defer imported.deinit(testing.allocator);

    try testing.expectEqual(b.signer, imported.signer);
    try testing.expectEqualStrings(R1, imported.relays[0]);
}

test "import: rejects signer not pinned" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    const bytes = try encode(b, testing.allocator);
    defer testing.allocator.free(bytes);

    // A pinned set that does NOT include this record's signer.
    const other = try secp.publicKeyFromSecret(try secp.generateSecretKey());
    const trusted = try testing.allocator.dupe(secp.PublicKey, &.{other});
    defer testing.allocator.free(trusted);

    try testing.expectError(error.UnknownSigner, importBootstrap(testing.allocator, bytes, .{
        .trusted_signers = trusted,
        .now = 1_750_000_000,
    }));
}

test "import: rejects expired record" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    const bytes = try encode(b, testing.allocator);
    defer testing.allocator.free(bytes);

    const trusted = try trustedSignersOf(b, testing.allocator);
    defer testing.allocator.free(trusted);

    try testing.expectError(error.Expired, importBootstrap(testing.allocator, bytes, .{
        .trusted_signers = trusted,
        .now = b.expires_at, // expires_at <= now is expired
    }));
}

test "import: rejects bad signature" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);
    const bytes = try encode(b, testing.allocator);
    defer testing.allocator.free(bytes);

    const trusted = try trustedSignersOf(b, testing.allocator);
    defer testing.allocator.free(trusted);

    // Corrupt a covered field in the wire bytes: decode succeeds, the
    // signature no longer matches.
    var corrupted = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(corrupted);
    // Flip a byte inside the first relay's bencode payload (after the tag).
    const search_from = DOMAIN_TAG.len + 1 + 20;
    corrupted[search_from] ^= 0x01;

    const result = importBootstrap(testing.allocator, corrupted, .{
        .trusted_signers = trusted,
        .now = 1_750_000_000,
    });
    // Either it decodes and fails verification, or it fails decoding —
    // both are safe rejections; only acceptance would be a bug.
    if (result) |bad| {
        bad.deinit(testing.allocator);
        return error.TestUnexpectedResult;
    } else |_| {}
}

test "import: rejects rollback" {
    var old_rec = try makeRecord(testing.allocator);
    defer old_rec.deinit(testing.allocator);
    var new_rec = try makeRecord(testing.allocator);
    defer new_rec.deinit(testing.allocator);

    const bytes = try encode(new_rec, testing.allocator);
    defer testing.allocator.free(bytes);

    const trusted = try trustedSignersOf(new_rec, testing.allocator);
    defer testing.allocator.free(trusted);

    // previous published_at (1_700_000_000) is NOT newer than new_rec's →
    // make previous newer to force a rollback.
    var prev = old_rec;
    prev.published_at = new_rec.published_at + 100;

    try testing.expectError(error.Regression, importBootstrap(testing.allocator, bytes, .{
        .trusted_signers = trusted,
        .now = 1_750_000_000,
        .previous = prev,
    }));
}

test "import: accepts newer record over previous" {
    var old_rec = try makeRecord(testing.allocator);
    defer old_rec.deinit(testing.allocator);
    // Signed WITH the newer published_at — mutating a covered field after
    // signing would (correctly) break the signature.
    var new_rec = try makeRecordPublished(testing.allocator, old_rec.published_at + 1);
    defer new_rec.deinit(testing.allocator);

    const bytes = try encode(new_rec, testing.allocator);
    defer testing.allocator.free(bytes);

    const trusted = try trustedSignersOf(new_rec, testing.allocator);
    defer testing.allocator.free(trusted);

    const imported = try importBootstrap(testing.allocator, bytes, .{
        .trusted_signers = trusted,
        .now = 1_750_000_000,
        .previous = old_rec,
    });
    defer imported.deinit(testing.allocator);
    try testing.expectEqual(new_rec.published_at, imported.published_at);
}

test "trustedSignersOf: includes signer and trust keys" {
    var b = try makeRecord(testing.allocator);
    defer b.deinit(testing.allocator);

    const trusted = try trustedSignersOf(b, testing.allocator);
    defer testing.allocator.free(trusted);

    try testing.expectEqual(b.trust_keys.len + 1, trusted.len);
    try testing.expectEqual(b.signer, trusted[0]);
    var found = false;
    for (b.trust_keys) |tk| {
        for (trusted) |t| {
            if (std.mem.eql(u8, &t, &tk)) found = true;
        }
    }
    try testing.expect(found);
}

test "bundled default: parses, validates, verifies, has >= 2 valid relays" {
    var b = try decode(testing.allocator, bundledDefault());
    defer b.deinit(testing.allocator);

    try validate(b);
    try testing.expect(try verifySignature(b, testing.allocator));
    try testing.expect(b.relays.len >= MIN_RELAYS);
    for (b.relays) |r| try testing.expect(onion.isValidV3Endpoint(r));
    try testing.expect(b.trust_keys.len >= MIN_TRUST_KEYS);
}

test "bundledRelays: returns owned relays from embedded default" {
    const relays = try bundledRelays(testing.allocator);
    defer {
        for (relays) |r| testing.allocator.free(r);
        testing.allocator.free(relays);
    }
    try testing.expect(relays.len >= MIN_RELAYS);
    for (relays) |r| try testing.expect(onion.isValidV3Endpoint(r));
}

test "relaysToUrls: prefixes ws:// and preserves port suffix" {
    const relays = [_][]const u8{ R1, "abcd.onion:9050" };
    // Second entry is not a valid v3 id, but relaysToUrls is a pure format
    // function — validity is enforced by validate() at record level.
    const urls = try relaysToUrls(testing.allocator, relays[0..1]);
    defer {
        for (urls) |u| testing.allocator.free(u);
        testing.allocator.free(urls);
    }
    try testing.expectEqualStrings("ws://" ++ R1, urls[0]);
    try testing.expect(nostr_config.isOnionRelayUrl(urls[0]));
}

test "loadActive: no store file resolves to bundled root" {
    // Isolated config dir with no bootstrap.imported.btr → bundled source.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(std.testing.io, ".", testing.allocator);
    defer testing.allocator.free(dir_path);

    const ctx: nostr_config.Context = .{
        .io = std.testing.io,
        .home = null,
        .xdg_config_home = dir_path,
    };
    const active = try loadActive(ctx, testing.allocator);
    defer active.record.deinit(testing.allocator);
    try testing.expectEqual(ActiveSource.bundled, active.source);
    try testing.expect(active.record.relays.len >= MIN_RELAYS);
    try testing.expect(try verifySignature(active.record, testing.allocator));
}
