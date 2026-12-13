//! Canonical release manifest (spec §3): versioned, domain-separated bytes,
//! strict validator, BIP-340 signed. Manifests are the trust anchor for the
//! run gate: resolve → verify → fetch → hash → admit.
const std = @import("std");
const Allocator = std.mem.Allocator;
const bencode = @import("bencode.zig");
const secp = @import("secp.zig");

/// Manifest format version. Reject unsupported versions (spec §3).
pub const MANIFEST_VERSION: u32 = 1;

/// Domain separation tag for manifest canonicalization (spec §3).
pub const DOMAIN_TAG: []const u8 = "carl/release-manifest/v1";

/// Domain separation tag for run profile canonicalization.
pub const RUN_PROFILE_DOMAIN: []const u8 = "carl/run-profile/v1";
/// Domain tag for the signing canonicalization (profile minus its signature
/// key). Separate tag so signing bytes can never be confused with wire bytes.
pub const SIGN_PROFILE_DOMAIN: []const u8 = "carl/run-profile-sign/v1";

/// Where a file's SHA-256 came from (spec §3).
pub const DigestSource = enum(u8) {
    /// Authoritative per-file SHA-256 obtained from upstream and pinned.
    pinned_upstream = 0,
    /// A trusted importer computed the digest of the exact bytes; signed as a
    /// mirror observation, NOT as a publisher signature.
    mirror_observation = 1,
};

/// Redistribution status for a release (spec §3).
pub const Redistribution = enum(u8) {
    allowed = 0,
    gated = 1,
    restricted = 2,
    unknown = 3,
};

/// One file in a release (spec §3).
pub const Entry = struct {
    /// Relative path within the release (no traversal, no leading slash).
    path: []const u8,
    /// File length in bytes.
    byte_length: u64,
    /// SHA-256 of the exact file bytes.
    sha256: [32]u8,
    /// SHA-256 of the canonical torrent descriptor bytes for this file.
    torrent_descriptor_hash: [32]u8,
    /// Provenance of the SHA-256 (pinned upstream vs mirror observation).
    digest_source: DigestSource,
};

/// A release manifest: the immutable, signed description of a model release
/// (spec §3). Entries must be sorted by path; no duplicates or case-fold
/// collisions; all paths must be safe (no traversal).
pub const Release = struct {
    version: u32,
    provider: []const u8,
    repo_id: []const u8,
    /// Immutable upstream git commit id (40-char lowercase hex), not a branch.
    upstream_revision: []const u8,
    published_at: i64,
    /// BIP-340 x-only public key of the mirror signer (32 bytes).
    mirror_signer: secp.PublicKey,
    license: []const u8,
    redistribution: Redistribution,
    /// Entries sorted by path; validator rejects duplicates and collisions.
    entries: []const Entry,

    pub fn deinit(self: Release, allocator: Allocator) void {
        allocator.free(self.provider);
        allocator.free(self.repo_id);
        allocator.free(self.upstream_revision);
        allocator.free(self.license);
        for (self.entries) |e| allocator.free(e.path);
        allocator.free(self.entries);
    }
};

/// Validation errors for Release (spec §3 validator requirements).
pub const ValidationError = error{
    UnsupportedVersion,
    EmptyField,
    BadRevision, // not 40-char lowercase hex
    EmptyEntries,
    BadPath, // traversal, absolute, backslash, drive, control, empty
    ZeroDigest, // all-zero SHA-256 or descriptor hash
    ByteLengthOverflow, // doesn't fit in bencode i64
    UnsortedEntries,
    DuplicatePath,
    CaseFoldCollision, // two paths equal under ASCII case folding
};

/// Validate a Release against spec §3 requirements. Returns the first error
/// found; success is `void`. Takes an allocator for the case-fold collision
/// check (sorts folded path copies).
pub fn validate(allocator: Allocator, release: Release) (ValidationError || error{OutOfMemory})!void {
    if (release.version != MANIFEST_VERSION) return error.UnsupportedVersion;
    if (release.provider.len == 0 or release.repo_id.len == 0 or release.license.len == 0) return error.EmptyField;
    if (!isGitRevision(release.upstream_revision)) return error.BadRevision;
    if (release.entries.len == 0) return error.EmptyEntries;

    // Per-entry checks.
    for (release.entries) |e| {
        if (!isSafePath(e.path)) return error.BadPath;
        if (e.byte_length > std.math.maxInt(i64)) return error.ByteLengthOverflow;
        if (isZero(e.sha256) or isZero(e.torrent_descriptor_hash)) return error.ZeroDigest;
    }

    // Sorted + no duplicates.
    for (release.entries, 0..) |e, i| {
        if (i == 0) continue;
        const ord = std.mem.order(u8, release.entries[i - 1].path, e.path);
        if (ord == .eq) return error.DuplicatePath;
        if (ord == .gt) return error.UnsortedEntries;
    }

    // Case-fold collision check: sort a copy of folded paths, check adjacent.
    var folded = try allocator.alloc([]const u8, release.entries.len);
    defer {
        for (folded) |f| allocator.free(f);
        allocator.free(folded);
    }
    for (release.entries, 0..) |e, i| {
        folded[i] = try asciiFold(allocator, e.path);
    }
    std.mem.sort([]const u8, folded, {}, lessFolded);
    for (folded, 0..) |f, i| {
        if (i == 0) continue;
        if (std.mem.eql(u8, folded[i - 1], f)) return error.CaseFoldCollision;
    }
}

fn lessFolded(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// True if `s` is a valid git revision (40-char lowercase hex).
fn isGitRevision(s: []const u8) bool {
    if (s.len != 40) return false;
    for (s) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return false;
    }
    return true;
}

/// True if `path` is safe: relative, no traversal, no backslash, no drive,
/// no control chars, no empty components.
fn isSafePath(path: []const u8) bool {
    if (path.len == 0) return false;
    if (path[0] == '/' or path[0] == '\\') return false;
    if (std.mem.indexOfScalar(u8, path, '\\') != null) return false;
    // Drive letter: "C:" at start.
    if (path.len >= 2 and ((path[0] | 0x20) >= 'a' and (path[0] | 0x20) <= 'z') and path[1] == ':') return false;
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |comp| {
        if (comp.len == 0) return false; // empty component (//, trailing /, leading /)
        if (std.mem.eql(u8, comp, "..")) return false;
        for (comp) |c| {
            if (c < 0x20 or c == 0x7f) return false; // control chars
        }
    }
    return true;
}

/// True if all bytes in a fixed-size array are zero.
fn isZero(bytes: anytype) bool {
    for (bytes) |b| {
        if (b != 0) return false;
    }
    return true;
}

/// ASCII case-fold: uppercase → lowercase.
fn asciiFold(allocator: Allocator, s: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, s.len);
    for (s, 0..) |c, i| {
        out[i] = if (c >= 'A' and c <= 'Z') c + 32 else c;
    }
    return out;
}

/// Canonical bytes for a Release: domain tag + "\n" + bencode dict with keys
/// in sorted order (spec §3: "versioned, canonical manifest bytes with domain
/// separation"). Caller owns the returned slice.
pub fn canonicalBytes(allocator: Allocator, release: Release) ![]u8 {
    // Build entries list (each entry dict with sorted keys).
    var entry_vals = try allocator.alloc(bencode.Value, release.entries.len);
    defer allocator.free(entry_vals);
    for (release.entries, 0..) |e, i| {
        var entry_dict = try allocator.alloc(bencode.Value.DictEntry, 5);
        // Keys sorted: byte_length, digest_source, path, sha256, torrent_descriptor_hash
        entry_dict[0] = .{ .key = "byte_length", .value = .{ .integer = @intCast(e.byte_length) } };
        entry_dict[1] = .{ .key = "digest_source", .value = .{ .integer = @intFromEnum(e.digest_source) } };
        entry_dict[2] = .{ .key = "path", .value = .{ .string = e.path } };
        entry_dict[3] = .{ .key = "sha256", .value = .{ .string = &release.entries[i].sha256 } };
        entry_dict[4] = .{ .key = "torrent_descriptor_hash", .value = .{ .string = &release.entries[i].torrent_descriptor_hash } };
        entry_vals[i] = .{ .dict = entry_dict };
    }

    // Build top-level dict (keys sorted: entries, license, mirror_signer,
    // provider, published_at, redistribution, repo_id, upstream_revision, version).
    var top_dict = try allocator.alloc(bencode.Value.DictEntry, 9);
    top_dict[0] = .{ .key = "entries", .value = .{ .list = entry_vals } };
    top_dict[1] = .{ .key = "license", .value = .{ .string = release.license } };
    top_dict[2] = .{ .key = "mirror_signer", .value = .{ .string = &release.mirror_signer } };
    top_dict[3] = .{ .key = "provider", .value = .{ .string = release.provider } };
    top_dict[4] = .{ .key = "published_at", .value = .{ .integer = release.published_at } };
    top_dict[5] = .{ .key = "redistribution", .value = .{ .integer = @intFromEnum(release.redistribution) } };
    top_dict[6] = .{ .key = "repo_id", .value = .{ .string = release.repo_id } };
    top_dict[7] = .{ .key = "upstream_revision", .value = .{ .string = release.upstream_revision } };
    top_dict[8] = .{ .key = "version", .value = .{ .integer = release.version } };

    const body = try bencode.encode(allocator, .{ .dict = top_dict });
    defer allocator.free(body);
    // Free intermediate structures (encode copies everything into body).
    allocator.free(top_dict);
    for (entry_vals) |ev| {
        if (ev == .dict) allocator.free(ev.dict);
    }

    // Prefix with domain tag.
    const out = try allocator.alloc(u8, DOMAIN_TAG.len + 1 + body.len);
    @memcpy(out[0..DOMAIN_TAG.len], DOMAIN_TAG);
    out[DOMAIN_TAG.len] = '\n';
    @memcpy(out[DOMAIN_TAG.len + 1 ..], body);
    return out;
}

/// SHA-256 digest of the canonical bytes (for signing and binding).
pub fn digest(allocator: Allocator, release: Release) ![32]u8 {
    const bytes = try canonicalBytes(allocator, release);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

/// Sign a Release with a secret key (BIP-340 over the digest).
pub fn sign(release: Release, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const d = try digest(allocator, release);
    return secp.sign(sk, d, null);
}

/// Verify a signature against a Release's mirror_signer.
pub fn verifySignature(release: Release, allocator: Allocator, sig: secp.Signature) !bool {
    const d = try digest(allocator, release);
    return secp.verify(sig, &d, release.mirror_signer);
}

/// DecodeError for manifest decoding (bencode errors + structural issues +
/// validation failures of the decoded release).
pub const DecodeError = bencode.DecodeError || ValidationError || error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    MissingKey,
    BadDigestLength,
};

/// Decode a Release from canonical bytes. Validates domain tag, key order,
/// field types, and runs validate() on the result. Caller owns the returned
/// Release (call release.deinit when done).
///
/// Two-phase design for leak-safety on adversarial input: phase 1 type-checks
/// and structure-checks the borrowed decode tree (no per-field allocation),
/// phase 2 dupes everything into the Release (only OOM can fail there).
pub fn decode(allocator: Allocator, bytes: []const u8) DecodeError!Release {
    // Check domain tag prefix.
    if (bytes.len < DOMAIN_TAG.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, DOMAIN_TAG)) return error.BadDomainTag;
    if (bytes[DOMAIN_TAG.len] != '\n') return error.BadDomainTag;

    // Decode bencode body. The Value owns all memory until freed below.
    var v = try bencode.decode(allocator, bytes[DOMAIN_TAG.len + 1 ..]);
    errdefer v.deinit(allocator);

    // Must be a dict.
    const top_dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };

    // Enforce exact key set in sorted order.
    const expected_keys = [_][]const u8{
        "entries",
        "license",
        "mirror_signer",
        "provider",
        "published_at",
        "redistribution",
        "repo_id",
        "upstream_revision",
        "version",
    };
    if (top_dict.len != expected_keys.len) return error.BadKeyOrder;
    for (top_dict, 0..) |entry, i| {
        if (!std.mem.eql(u8, entry.key, expected_keys[i])) return error.BadKeyOrder;
    }

    // ---- Phase 1: borrow + type-check everything (no dupes yet). ----
    const version_val = findDictValue(top_dict, "version") orelse return error.MissingKey;
    const version = try requireInt(version_val);
    if (version < 0 or version > std.math.maxInt(u32)) return error.BadField;

    const provider_s = try requireBorrowedString(findDictValue(top_dict, "provider") orelse return error.MissingKey);
    const repo_id_s = try requireBorrowedString(findDictValue(top_dict, "repo_id") orelse return error.MissingKey);
    const revision_s = try requireBorrowedString(findDictValue(top_dict, "upstream_revision") orelse return error.MissingKey);
    const license_s = try requireBorrowedString(findDictValue(top_dict, "license") orelse return error.MissingKey);

    const published_at = try requireInt(findDictValue(top_dict, "published_at") orelse return error.MissingKey);

    const signer_s = try requireBorrowedString(findDictValue(top_dict, "mirror_signer") orelse return error.MissingKey);
    if (signer_s.len != 32) return error.BadDigestLength;
    var mirror_signer: secp.PublicKey = undefined;
    @memcpy(&mirror_signer, signer_s);

    const redistrib_int = try requireInt(findDictValue(top_dict, "redistribution") orelse return error.MissingKey);
    if (redistrib_int < 0 or redistrib_int > 3) return error.BadField;

    const entries_list = switch (findDictValue(top_dict, "entries") orelse return error.BadStructure) {
        .list => |l| l,
        else => return error.BadStructure,
    };

    // Per-entry borrow + type-check.
    const entry_keys = [_][]const u8{ "byte_length", "digest_source", "path", "sha256", "torrent_descriptor_hash" };
    const parsed = try allocator.alloc(ParsedEntry, entries_list.len);
    defer allocator.free(parsed);
    for (entries_list, 0..) |entry_val, i| {
        const entry_dict = switch (entry_val) {
            .dict => |d| d,
            else => return error.BadStructure,
        };
        if (entry_dict.len != entry_keys.len) return error.BadKeyOrder;
        for (entry_dict, 0..) |eentry, j| {
            if (!std.mem.eql(u8, eentry.key, entry_keys[j])) return error.BadKeyOrder;
        }
        const blen = try requireInt(findDictValue(entry_dict, "byte_length") orelse return error.MissingKey);
        if (blen < 0) return error.BadField;
        const ds_int = try requireInt(findDictValue(entry_dict, "digest_source") orelse return error.MissingKey);
        if (ds_int < 0 or ds_int > 1) return error.BadField;
        const path_s = try requireBorrowedString(findDictValue(entry_dict, "path") orelse return error.MissingKey);
        const sha_s = try requireBorrowedString(findDictValue(entry_dict, "sha256") orelse return error.MissingKey);
        if (sha_s.len != 32) return error.BadDigestLength;
        const tdh_s = try requireBorrowedString(findDictValue(entry_dict, "torrent_descriptor_hash") orelse return error.MissingKey);
        if (tdh_s.len != 32) return error.BadDigestLength;
        var sha256: [32]u8 = undefined;
        @memcpy(&sha256, sha_s);
        var tdh: [32]u8 = undefined;
        @memcpy(&tdh, tdh_s);
        parsed[i] = .{
            .path = path_s,
            .byte_length = @intCast(blen),
            .sha256 = sha256,
            .torrent_descriptor_hash = tdh,
            .digest_source = @enumFromInt(@as(u8, @intCast(ds_int))),
        };
    }

    // ---- Phase 2: dupe into owned Release (only OOM can fail here). ----
    var release = Release{
        .version = @intCast(version),
        .provider = undefined,
        .repo_id = undefined,
        .upstream_revision = undefined,
        .published_at = published_at,
        .mirror_signer = mirror_signer,
        .license = undefined,
        .redistribution = @enumFromInt(@as(u8, @intCast(redistrib_int))),
        .entries = undefined,
    };
    release.provider = try allocator.dupe(u8, provider_s);
    errdefer allocator.free(release.provider);
    release.repo_id = try allocator.dupe(u8, repo_id_s);
    errdefer allocator.free(release.repo_id);
    release.upstream_revision = try allocator.dupe(u8, revision_s);
    errdefer allocator.free(release.upstream_revision);
    release.license = try allocator.dupe(u8, license_s);
    errdefer allocator.free(release.license);

    const entries_slice = try allocator.alloc(Entry, parsed.len);
    errdefer allocator.free(entries_slice);
    var filled: usize = 0;
    errdefer {
        for (entries_slice[0..filled]) |e| allocator.free(e.path);
    }
    for (parsed, 0..) |pe, i| {
        entries_slice[i].path = try allocator.dupe(u8, pe.path);
        filled += 1;
        entries_slice[i].byte_length = pe.byte_length;
        entries_slice[i].sha256 = pe.sha256;
        entries_slice[i].torrent_descriptor_hash = pe.torrent_descriptor_hash;
        entries_slice[i].digest_source = pe.digest_source;
    }
    release.entries = entries_slice;

    // Validate the decoded release. On failure the error propagates through
    // `try` and the errdefer chain frees the duped fields, entry paths, and
    // the tree (errdefer frees the same pointers release.deinit would).
    try validate(allocator, release);

    // All fields owned; free the borrowed decode tree.
    v.deinit(allocator);

    return release;
}

/// Borrowed per-entry parse result (phase 1 → phase 2 handoff).
const ParsedEntry = struct {
    path: []const u8,
    byte_length: u64,
    sha256: [32]u8,
    torrent_descriptor_hash: [32]u8,
    digest_source: DigestSource,
};

/// Helper: find a dict entry's value by key.
fn findDictValue(dict: []const bencode.Value.DictEntry, key: []const u8) ?bencode.Value {
    for (dict) |entry| {
        if (std.mem.eql(u8, entry.key, key)) return entry.value;
    }
    return null;
}

/// Helper: require an integer value.
fn requireInt(v: bencode.Value) DecodeError!i64 {
    return v.asInt() orelse error.BadField;
}

/// Helper: require a string value, returned BORROWED (caller must not free
/// unless it dupes first).
fn requireBorrowedString(v: bencode.Value) DecodeError![]const u8 {
    return v.asString() orelse error.BadField;
}

// ===========================================================================
// Run profile record (spec §3: "A separate run profile binds required files,
// runner/build ID, tokenizer, template, quant, context limits and test
// evidence."). Self-contained: carries its own signer + signature so a
// profile can be shipped and verified without out-of-band material.
// run_profile_id (spec §5, worker offers) = hex of profileDigest().
// ===========================================================================

pub const RUN_PROFILE_VERSION: u32 = 1;

/// Validation errors for RunProfile.
pub const RunProfileError = error{
    UnsupportedVersion,
    EmptyField, // any of the string binds empty
    ZeroReleaseDigest, // profile not bound to a release
    EmptyRequiredPaths,
    BadPath, // traversal, absolute, backslash, drive, control, empty
    UnsortedRequiredPaths,
    DuplicateRequiredPath,
    BadContextLimit, // 0 or > i32 max (absurd context window)
};

pub const RunProfile = struct {
    version: u32,
    /// SHA-256 of the bound Release's canonical bytes (identity binding).
    release_digest: [32]u8,
    /// Required file paths within the release entries. Sorted, unique, safe.
    required_paths: []const []const u8,
    /// Runner/build identifier that executes this profile.
    runner_build_id: []const u8,
    /// Tokenizer name or tokenizer file path within the release.
    tokenizer: []const u8,
    /// Chat template name or template file path within the release.
    template: []const u8,
    /// Quantization label (e.g. "Q4_K_M", "TFQ").
    quant: []const u8,
    /// Context window limit in tokens (1..i32 max).
    context_limit: u64,
    /// Test evidence: digest of the exact test run (e.g. "sha256:<hex>") or
    /// an onion reference where the evidence log lives.
    test_evidence: []const u8,
    /// BIP-340 x-only public key of the profile signer (32 bytes).
    signer: secp.PublicKey,
    /// Signature over the canonical-bytes digest (64 bytes).
    signature: secp.Signature,

    pub fn deinit(self: RunProfile, allocator: Allocator) void {
        for (self.required_paths) |p| allocator.free(p);
        allocator.free(self.required_paths);
        allocator.free(self.runner_build_id);
        allocator.free(self.tokenizer);
        allocator.free(self.template);
        allocator.free(self.quant);
        allocator.free(self.test_evidence);
    }
};

/// Validate a RunProfile structurally. Signature verification is separate
/// (verifyProfileSignature) so callers can decode-then-inspect before
/// trusting the signer.
pub fn validateProfile(profile: RunProfile) RunProfileError!void {
    if (profile.version != RUN_PROFILE_VERSION) return error.UnsupportedVersion;
    if (profile.runner_build_id.len == 0 or profile.tokenizer.len == 0 or
        profile.template.len == 0 or profile.quant.len == 0 or
        profile.test_evidence.len == 0) return error.EmptyField;
    if (isZero(profile.release_digest)) return error.ZeroReleaseDigest;
    if (profile.context_limit == 0 or profile.context_limit > std.math.maxInt(i32)) return error.BadContextLimit;
    if (profile.required_paths.len == 0) return error.EmptyRequiredPaths;
    for (profile.required_paths) |p| {
        if (!isSafePath(p)) return error.BadPath;
    }
    for (profile.required_paths, 0..) |p, i| {
        if (i == 0) continue;
        const ord = std.mem.order(u8, profile.required_paths[i - 1], p);
        if (ord == .eq) return error.DuplicateRequiredPath;
        if (ord == .gt) return error.UnsortedRequiredPaths;
    }
}

/// Shared canonicalization. With include_signature=true produces the WIRE
/// bytes (11 keys, RUN_PROFILE_DOMAIN tag) that decodeProfile() reads and
/// that run_profile_id hashes. With false produces the SIGNING bytes (10
/// keys, signature omitted, SIGN_PROFILE_DOMAIN tag) that the BIP-340
/// signature covers — the signature cannot cover itself.
fn canonicalProfileBytesImpl(
    comptime include_signature: bool,
    allocator: Allocator,
    profile: RunProfile,
) ![]u8 {
    // Required paths list.
    var path_vals = try allocator.alloc(bencode.Value, profile.required_paths.len);
    defer allocator.free(path_vals);
    for (profile.required_paths, 0..) |p, i| {
        path_vals[i] = .{ .string = p };
    }

    // Top-level dict, keys in sorted order. Wire form: context_limit, quant,
    // release_digest, required_paths, runner_build_id, signature, signer,
    // template, test_evidence, tokenizer, version. Signing form: same minus
    // signature.
    const n: usize = if (include_signature) 11 else 10;
    var top_dict = try allocator.alloc(bencode.Value.DictEntry, n);
    var idx: usize = 0;
    top_dict[idx] = .{ .key = "context_limit", .value = .{ .integer = @intCast(profile.context_limit) } };
    idx += 1;
    top_dict[idx] = .{ .key = "quant", .value = .{ .string = profile.quant } };
    idx += 1;
    top_dict[idx] = .{ .key = "release_digest", .value = .{ .string = &profile.release_digest } };
    idx += 1;
    top_dict[idx] = .{ .key = "required_paths", .value = .{ .list = path_vals } };
    idx += 1;
    top_dict[idx] = .{ .key = "runner_build_id", .value = .{ .string = profile.runner_build_id } };
    idx += 1;
    if (include_signature) {
        top_dict[idx] = .{ .key = "signature", .value = .{ .string = &profile.signature } };
        idx += 1;
    }
    top_dict[idx] = .{ .key = "signer", .value = .{ .string = &profile.signer } };
    idx += 1;
    top_dict[idx] = .{ .key = "template", .value = .{ .string = profile.template } };
    idx += 1;
    top_dict[idx] = .{ .key = "test_evidence", .value = .{ .string = profile.test_evidence } };
    idx += 1;
    top_dict[idx] = .{ .key = "tokenizer", .value = .{ .string = profile.tokenizer } };
    idx += 1;
    top_dict[idx] = .{ .key = "version", .value = .{ .integer = @intCast(profile.version) } };
    idx += 1;

    const body = try bencode.encode(allocator, .{ .dict = top_dict });
    defer allocator.free(body);
    allocator.free(top_dict);

    // Prefix with the domain tag for this canonicalization.
    const tag: []const u8 = if (include_signature) RUN_PROFILE_DOMAIN else SIGN_PROFILE_DOMAIN;
    const out = try allocator.alloc(u8, tag.len + 1 + body.len);
    @memcpy(out[0..tag.len], tag);
    out[tag.len] = '\n';
    @memcpy(out[tag.len + 1 ..], body);
    return out;
}

/// Wire canonical bytes for a RunProfile (includes the signature field).
/// Caller owns the returned slice.
pub fn canonicalProfileBytes(allocator: Allocator, profile: RunProfile) ![]u8 {
    return canonicalProfileBytesImpl(true, allocator, profile);
}

/// Signing canonical bytes: identical to the wire form except the `signature`
/// key is omitted and the SIGN_PROFILE_DOMAIN tag is used. Caller owns the
/// returned slice.
pub fn canonicalSigningBytes(allocator: Allocator, profile: RunProfile) ![]u8 {
    return canonicalProfileBytesImpl(false, allocator, profile);
}

/// SHA-256 digest of a RunProfile's WIRE bytes. This digest, hex-encoded,
/// is the run_profile_id referenced by worker offers (spec §5). Stable for
/// a fully signed record (the signature is part of the hashed bytes).
pub fn profileDigest(allocator: Allocator, profile: RunProfile) ![32]u8 {
    const bytes = try canonicalProfileBytes(allocator, profile);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

/// SHA-256 digest of a RunProfile's SIGNING bytes (signature key omitted).
/// This is what signProfile()/verifyProfileSignature() operate on.
pub fn signingDigest(allocator: Allocator, profile: RunProfile) ![32]u8 {
    const bytes = try canonicalSigningBytes(allocator, profile);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

/// Sign a RunProfile: signs the signing digest (signature key excluded, so
/// the signature does not cover itself); store the result in the profile's
/// `signature` field.
pub fn signProfile(profile: RunProfile, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const d = try signingDigest(allocator, profile);
    return secp.sign(sk, d, null);
}

/// Verify a RunProfile's embedded signature over its signing digest.
pub fn verifyProfileSignature(profile: RunProfile, allocator: Allocator) !bool {
    const d = try signingDigest(allocator, profile);
    return secp.verify(profile.signature, &d, profile.signer);
}

/// DecodeError for run-profile decoding.
pub const ProfileDecodeError = bencode.DecodeError || RunProfileError || error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    MissingKey,
    BadDigestLength,
};

/// Helper: require an integer for profile decoding.
fn requireProfileInt(v: bencode.Value) ProfileDecodeError!i64 {
    return v.asInt() orelse error.BadField;
}

/// Helper: require a borrowed string for profile decoding.
fn requireProfileString(v: bencode.Value) ProfileDecodeError![]const u8 {
    return v.asString() orelse error.BadField;
}

/// Decode a RunProfile from canonical bytes. Validates domain tag, key order,
/// and field types, then runs validateProfile(). Signature verification is
/// NOT performed here (call verifyProfileSignature on the result) so callers
/// can inspect an untrusted profile before deciding to trust its signer.
/// Caller owns the returned RunProfile (call profile.deinit when done).
///
/// Two-phase design mirrors decode(): phase 1 borrows + type-checks the tree
/// (no allocation per field), phase 2 dupes everything (only OOM can fail).
pub fn decodeProfile(allocator: Allocator, bytes: []const u8) ProfileDecodeError!RunProfile {
    // Check domain tag prefix.
    if (bytes.len < RUN_PROFILE_DOMAIN.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, RUN_PROFILE_DOMAIN)) return error.BadDomainTag;
    if (bytes[RUN_PROFILE_DOMAIN.len] != '\n') return error.BadDomainTag;

    // Decode bencode body.
    var v = try bencode.decode(allocator, bytes[RUN_PROFILE_DOMAIN.len + 1 ..]);
    errdefer v.deinit(allocator);

    const top_dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };

    // Enforce exact key set in sorted order.
    const expected_keys = [_][]const u8{
        "context_limit",
        "quant",
        "release_digest",
        "required_paths",
        "runner_build_id",
        "signature",
        "signer",
        "template",
        "test_evidence",
        "tokenizer",
        "version",
    };
    if (top_dict.len != expected_keys.len) return error.BadKeyOrder;
    for (top_dict, 0..) |entry, i| {
        if (!std.mem.eql(u8, entry.key, expected_keys[i])) return error.BadKeyOrder;
    }

    // ---- Phase 1: borrow + type-check everything (no dupes yet). ----
    const version = try requireProfileInt(findDictValue(top_dict, "version") orelse return error.MissingKey);
    if (version < 0 or version > std.math.maxInt(u32)) return error.BadField;

    const context_limit = try requireProfileInt(findDictValue(top_dict, "context_limit") orelse return error.MissingKey);
    if (context_limit < 0 or context_limit > std.math.maxInt(i32)) return error.BadField;

    const rd_s = try requireProfileString(findDictValue(top_dict, "release_digest") orelse return error.MissingKey);
    if (rd_s.len != 32) return error.BadDigestLength;
    var release_digest: [32]u8 = undefined;
    @memcpy(&release_digest, rd_s);

    const paths_list = switch (findDictValue(top_dict, "required_paths") orelse return error.BadStructure) {
        .list => |l| l,
        else => return error.BadStructure,
    };
    // Borrow + type-check every path (no per-path allocation).
    for (paths_list) |pv| {
        _ = try requireProfileString(pv);
    }

    const runner_s = try requireProfileString(findDictValue(top_dict, "runner_build_id") orelse return error.MissingKey);
    const tokenizer_s = try requireProfileString(findDictValue(top_dict, "tokenizer") orelse return error.MissingKey);
    const template_s = try requireProfileString(findDictValue(top_dict, "template") orelse return error.MissingKey);
    const quant_s = try requireProfileString(findDictValue(top_dict, "quant") orelse return error.MissingKey);
    const evidence_s = try requireProfileString(findDictValue(top_dict, "test_evidence") orelse return error.MissingKey);

    const signer_s = try requireProfileString(findDictValue(top_dict, "signer") orelse return error.MissingKey);
    if (signer_s.len != 32) return error.BadDigestLength;
    var signer: secp.PublicKey = undefined;
    @memcpy(&signer, signer_s);

    const sig_s = try requireProfileString(findDictValue(top_dict, "signature") orelse return error.MissingKey);
    if (sig_s.len != 64) return error.BadDigestLength;
    var signature: secp.Signature = undefined;
    @memcpy(&signature, sig_s);

    // ---- Phase 2: dupe into owned RunProfile (only OOM can fail here). ----
    var profile = RunProfile{
        .version = @intCast(version),
        .release_digest = release_digest,
        .required_paths = undefined,
        .runner_build_id = undefined,
        .tokenizer = undefined,
        .template = undefined,
        .quant = undefined,
        .context_limit = @intCast(context_limit),
        .test_evidence = undefined,
        .signer = signer,
        .signature = signature,
    };
    profile.runner_build_id = try allocator.dupe(u8, runner_s);
    errdefer allocator.free(profile.runner_build_id);
    profile.tokenizer = try allocator.dupe(u8, tokenizer_s);
    errdefer allocator.free(profile.tokenizer);
    profile.template = try allocator.dupe(u8, template_s);
    errdefer allocator.free(profile.template);
    profile.quant = try allocator.dupe(u8, quant_s);
    errdefer allocator.free(profile.quant);
    profile.test_evidence = try allocator.dupe(u8, evidence_s);
    errdefer allocator.free(profile.test_evidence);

    const paths_slice = try allocator.alloc([]const u8, paths_list.len);
    errdefer allocator.free(paths_slice);
    var filled: usize = 0;
    errdefer {
        for (paths_slice[0..filled]) |p| allocator.free(p);
    }
    for (paths_list) |pv| {
        paths_slice[filled] = try allocator.dupe(u8, pv.asString().?);
        filled += 1;
    }
    profile.required_paths = paths_slice;

    // Validate. On failure the error propagates through `try` and the
    // errdefer chain frees the duped fields, paths, and the tree.
    try validateProfile(profile);

    // All fields owned; free the borrowed decode tree.
    v.deinit(allocator);

    return profile;
}

// ===========================================================================
// Tests
// ===========================================================================

test "manifest: isGitRevision" {
    try std.testing.expect(isGitRevision("0123456789abcdef0123456789abcdef01234567"));
    try std.testing.expect(!isGitRevision("main"));
    try std.testing.expect(!isGitRevision("0123456789ABCDEF0123456789abcdef01234567")); // uppercase
    try std.testing.expect(!isGitRevision("0123456789abcdef0123456789abcdef0123456")); // 39 chars
}

test "manifest: isSafePath" {
    try std.testing.expect(isSafePath("model.bin"));
    try std.testing.expect(isSafePath("dir/file.txt"));
    try std.testing.expect(!isSafePath(""));
    try std.testing.expect(!isSafePath("/absolute"));
    try std.testing.expect(!isSafePath("C:drive"));
    try std.testing.expect(!isSafePath("back\\slash"));
    try std.testing.expect(!isSafePath("../traversal"));
    try std.testing.expect(!isSafePath("dir/../up"));
    try std.testing.expect(!isSafePath("dir//empty"));
    try std.testing.expect(!isSafePath("trailing/"));
}

test "manifest: isZero" {
    const zero: [32]u8 = [_]u8{0} ** 32;
    const nonzero: [32]u8 = [_]u8{1} ++ [_]u8{0} ** 31;
    try std.testing.expect(isZero(zero));
    try std.testing.expect(!isZero(nonzero));
}

test "manifest: multi-entry canonical round-trip keeps per-entry digests" {
    // Regression: canonicalBytes used to take &e.sha256 from the loop-local
    // Entry copy, so every entry's digest slice dangled to the same stack
    // slot and encode emitted the LAST entry's sha256 for all entries.
    const allocator = std.testing.allocator;
    const e = [_]Entry{
        .{ .path = "a", .byte_length = 10, .sha256 = [_]u8{0x11} ** 32, .torrent_descriptor_hash = [_]u8{0x22} ** 32, .digest_source = .mirror_observation },
        .{ .path = "b", .byte_length = 20, .sha256 = [_]u8{0x33} ** 32, .torrent_descriptor_hash = [_]u8{0x44} ** 32, .digest_source = .pinned_upstream },
    };
    const r = Release{
        .version = MANIFEST_VERSION,
        .provider = "p",
        .repo_id = "r",
        .upstream_revision = "0123456789abcdef0123456789abcdef01234567",
        .published_at = 0,
        .mirror_signer = [_]u8{0} ** 32,
        .license = "MIT",
        .redistribution = .allowed,
        .entries = &e,
    };
    const cb = try canonicalBytes(allocator, r);
    defer allocator.free(cb);
    var decoded = try decode(allocator, cb);
    defer decoded.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), decoded.entries.len);
    try std.testing.expectEqualSlices(u8, &e[0].sha256, &decoded.entries[0].sha256);
    try std.testing.expectEqualSlices(u8, &e[0].torrent_descriptor_hash, &decoded.entries[0].torrent_descriptor_hash);
    try std.testing.expectEqualSlices(u8, &e[1].sha256, &decoded.entries[1].sha256);
    try std.testing.expectEqualSlices(u8, &e[1].torrent_descriptor_hash, &decoded.entries[1].torrent_descriptor_hash);
    try std.testing.expectEqualStrings("a", decoded.entries[0].path);
    try std.testing.expectEqualStrings("b", decoded.entries[1].path);
    // Canonical bytes must be a pure function of the release: re-canonicalizing
    // the decoded release yields identical bytes.
    const cb2 = try canonicalBytes(allocator, decoded);
    defer allocator.free(cb2);
    try std.testing.expectEqualSlices(u8, cb, cb2);
}

test "manifest: validate rejects bad version" {
    const allocator = std.testing.allocator;
    const e = [_]Entry{.{
        .path = "a",
        .byte_length = 1,
        .sha256 = [_]u8{1} ** 32,
        .torrent_descriptor_hash = [_]u8{2} ** 32,
        .digest_source = .pinned_upstream,
    }};
    const r = Release{
        .version = 999,
        .provider = "p",
        .repo_id = "r",
        .upstream_revision = "0123456789abcdef0123456789abcdef01234567",
        .published_at = 0,
        .mirror_signer = [_]u8{0} ** 32,
        .license = "MIT",
        .redistribution = .allowed,
        .entries = &e,
    };
    try std.testing.expectError(error.UnsupportedVersion, validate(allocator, r));
}

test "manifest: validate rejects unsorted entries" {
    const allocator = std.testing.allocator;
    const e = [_]Entry{
        .{ .path = "b", .byte_length = 1, .sha256 = [_]u8{1} ** 32, .torrent_descriptor_hash = [_]u8{2} ** 32, .digest_source = .pinned_upstream },
        .{ .path = "a", .byte_length = 1, .sha256 = [_]u8{1} ** 32, .torrent_descriptor_hash = [_]u8{2} ** 32, .digest_source = .pinned_upstream },
    };
    const r = Release{
        .version = MANIFEST_VERSION,
        .provider = "p",
        .repo_id = "r",
        .upstream_revision = "0123456789abcdef0123456789abcdef01234567",
        .published_at = 0,
        .mirror_signer = [_]u8{0} ** 32,
        .license = "MIT",
        .redistribution = .allowed,
        .entries = &e,
    };
    try std.testing.expectError(error.UnsortedEntries, validate(allocator, r));
}

test "manifest: validate rejects duplicate paths" {
    const allocator = std.testing.allocator;
    const e = [_]Entry{
        .{ .path = "a", .byte_length = 1, .sha256 = [_]u8{1} ** 32, .torrent_descriptor_hash = [_]u8{2} ** 32, .digest_source = .pinned_upstream },
        .{ .path = "a", .byte_length = 1, .sha256 = [_]u8{1} ** 32, .torrent_descriptor_hash = [_]u8{2} ** 32, .digest_source = .pinned_upstream },
    };
    const r = Release{
        .version = MANIFEST_VERSION,
        .provider = "p",
        .repo_id = "r",
        .upstream_revision = "0123456789abcdef0123456789abcdef01234567",
        .published_at = 0,
        .mirror_signer = [_]u8{0} ** 32,
        .license = "MIT",
        .redistribution = .allowed,
        .entries = &e,
    };
    try std.testing.expectError(error.DuplicatePath, validate(allocator, r));
}

test "manifest: validate rejects case-fold collision" {
    const allocator = std.testing.allocator;
    const e = [_]Entry{
        .{ .path = "A", .byte_length = 1, .sha256 = [_]u8{1} ** 32, .torrent_descriptor_hash = [_]u8{2} ** 32, .digest_source = .pinned_upstream },
        .{ .path = "a", .byte_length = 1, .sha256 = [_]u8{1} ** 32, .torrent_descriptor_hash = [_]u8{2} ** 32, .digest_source = .pinned_upstream },
    };
    const r = Release{
        .version = MANIFEST_VERSION,
        .provider = "p",
        .repo_id = "r",
        .upstream_revision = "0123456789abcdef0123456789abcdef01234567",
        .published_at = 0,
        .mirror_signer = [_]u8{0} ** 32,
        .license = "MIT",
        .redistribution = .allowed,
        .entries = &e,
    };
    try std.testing.expectError(error.CaseFoldCollision, validate(allocator, r));
}

test "manifest: canonicalBytes + digest deterministic" {
    const allocator = std.testing.allocator;
    const e = [_]Entry{.{
        .path = "a",
        .byte_length = 100,
        .sha256 = [_]u8{0xAB} ** 32,
        .torrent_descriptor_hash = [_]u8{0xCD} ** 32,
        .digest_source = .pinned_upstream,
    }};
    const r = Release{
        .version = MANIFEST_VERSION,
        .provider = "stacc",
        .repo_id = "test/model",
        .upstream_revision = "0123456789abcdef0123456789abcdef01234567",
        .published_at = 1700000000,
        .mirror_signer = [_]u8{0x02} ** 32,
        .license = "MIT",
        .redistribution = .allowed,
        .entries = &e,
    };
    const b1 = try canonicalBytes(allocator, r);
    defer allocator.free(b1);
    const b2 = try canonicalBytes(allocator, r);
    defer allocator.free(b2);
    try std.testing.expectEqualSlices(u8, b1, b2);
    const d1 = try digest(allocator, r);
    const d2 = try digest(allocator, r);
    try std.testing.expectEqualSlices(u8, &d1, &d2);
}

// ---- RunProfile tests ----

fn makeTestProfile(paths: []const []const u8) RunProfile {
    return .{
        .version = RUN_PROFILE_VERSION,
        .release_digest = [_]u8{0xAB} ** 32,
        .required_paths = paths,
        .runner_build_id = "runner-1",
        .tokenizer = "tokenizer.json",
        .template = "chatml.jinja",
        .quant = "Q4_K_M",
        .context_limit = 8192,
        .test_evidence = "sha256:" ++ ("0" ** 64),
        .signer = [_]u8{0x02} ** 32,
        .signature = [_]u8{0x03} ** 64,
    };
}

test "runprofile: validate accepts well-formed profile" {
    const paths = [_][]const u8{ "model.gguf", "tokenizer.json" };
    try validateProfile(makeTestProfile(&paths));
}

test "runprofile: validate rejects bad version" {
    const paths = [_][]const u8{"a"};
    var p = makeTestProfile(&paths);
    p.version = 999;
    try std.testing.expectError(error.UnsupportedVersion, validateProfile(p));
}

test "runprofile: validate rejects unsorted required paths" {
    const paths = [_][]const u8{ "b", "a" };
    try std.testing.expectError(error.UnsortedRequiredPaths, validateProfile(makeTestProfile(&paths)));
}

test "runprofile: validate rejects duplicate required paths" {
    const paths = [_][]const u8{ "a", "a" };
    try std.testing.expectError(error.DuplicateRequiredPath, validateProfile(makeTestProfile(&paths)));
}

test "runprofile: validate rejects path traversal" {
    const paths = [_][]const u8{"../evil"};
    try std.testing.expectError(error.BadPath, validateProfile(makeTestProfile(&paths)));
}

test "runprofile: validate rejects zero release digest" {
    const paths = [_][]const u8{"a"};
    var p = makeTestProfile(&paths);
    p.release_digest = [_]u8{0} ** 32;
    try std.testing.expectError(error.ZeroReleaseDigest, validateProfile(p));
}

test "runprofile: validate rejects zero context limit" {
    const paths = [_][]const u8{"a"};
    var p = makeTestProfile(&paths);
    p.context_limit = 0;
    try std.testing.expectError(error.BadContextLimit, validateProfile(p));
}

test "runprofile: validate rejects absurd context limit" {
    const paths = [_][]const u8{"a"};
    var p = makeTestProfile(&paths);
    p.context_limit = std.math.maxInt(i64);
    try std.testing.expectError(error.BadContextLimit, validateProfile(p));
}

test "runprofile: validate rejects empty required paths" {
    const p = makeTestProfile(&[_][]const u8{});
    try std.testing.expectError(error.EmptyRequiredPaths, validateProfile(p));
}

test "runprofile: validate rejects empty string fields" {
    const paths = [_][]const u8{"a"};
    var p = makeTestProfile(&paths);
    p.quant = "";
    try std.testing.expectError(error.EmptyField, validateProfile(p));
}

test "runprofile: canonical bytes deterministic" {
    const allocator = std.testing.allocator;
    const paths = [_][]const u8{ "model.gguf", "tokenizer.json" };
    const p = makeTestProfile(&paths);
    const b1 = try canonicalProfileBytes(allocator, p);
    defer allocator.free(b1);
    const b2 = try canonicalProfileBytes(allocator, p);
    defer allocator.free(b2);
    try std.testing.expectEqualSlices(u8, b1, b2);
    try std.testing.expect(std.mem.startsWith(u8, b1, RUN_PROFILE_DOMAIN));
    const d1 = try profileDigest(allocator, p);
    const d2 = try profileDigest(allocator, p);
    try std.testing.expectEqualSlices(u8, &d1, &d2);
}

test "runprofile: sign + verify roundtrip; tamper fails" {
    const allocator = std.testing.allocator;
    const sk = try secp.generateSecretKey();
    const pk = try secp.publicKeyFromSecret(sk);
    const paths = [_][]const u8{ "model.gguf", "tokenizer.json" };
    var p = makeTestProfile(&paths);
    p.signer = pk;
    p.signature = try signProfile(p, allocator, sk);
    try std.testing.expect(try verifyProfileSignature(p, allocator));

    // Tamper one field -> signature must fail.
    p.quant = "Q8_0";
    try std.testing.expect(!try verifyProfileSignature(p, allocator));
}

test "runprofile: signing bytes omit signature key; signing digest stable across signing" {
    const allocator = std.testing.allocator;
    const sk = try secp.generateSecretKey();
    const pk = try secp.publicKeyFromSecret(sk);
    const paths = [_][]const u8{ "model.gguf", "tokenizer.json" };
    var p = makeTestProfile(&paths);
    p.signer = pk;

    // Signing canonicalization: separate domain tag, no "signature" key.
    const sign_bytes = try canonicalSigningBytes(allocator, p);
    defer allocator.free(sign_bytes);
    try std.testing.expect(std.mem.startsWith(u8, sign_bytes, SIGN_PROFILE_DOMAIN));
    try std.testing.expect(std.mem.indexOf(u8, sign_bytes, "signature") == null);
    const wire_bytes = try canonicalProfileBytes(allocator, p);
    defer allocator.free(wire_bytes);
    try std.testing.expect(std.mem.indexOf(u8, wire_bytes, "signature") != null);

    // Core invariant: storing the signature must NOT change the signing
    // digest (otherwise verify-after-sign can never pass).
    const d_unsigned = try signingDigest(allocator, p);
    p.signature = try signProfile(p, allocator, sk);
    const d_signed = try signingDigest(allocator, p);
    try std.testing.expectEqualSlices(u8, &d_unsigned, &d_signed);
    try std.testing.expect(try verifyProfileSignature(p, allocator));

    // The wire digest (run_profile_id) DOES include the signature: signing
    // changes it, and it is stable for the fully signed record.
    const w1 = try profileDigest(allocator, p);
    const w2 = try profileDigest(allocator, p);
    try std.testing.expectEqualSlices(u8, &w1, &w2);
    try std.testing.expect(!std.mem.eql(u8, &w1, &d_signed));
}

test "runprofile: decode roundtrip" {
    const allocator = std.testing.allocator;
    const sk = try secp.generateSecretKey();
    const pk = try secp.publicKeyFromSecret(sk);
    const paths = [_][]const u8{ "model.gguf", "tokenizer.json" };
    var p = makeTestProfile(&paths);
    p.signer = pk;
    p.signature = try signProfile(p, allocator, sk);

    const bytes = try canonicalProfileBytes(allocator, p);
    defer allocator.free(bytes);

    var decoded = try decodeProfile(allocator, bytes);
    defer decoded.deinit(allocator);

    try std.testing.expectEqual(p.version, decoded.version);
    try std.testing.expectEqualSlices(u8, &p.release_digest, &decoded.release_digest);
    try std.testing.expectEqual(p.required_paths.len, decoded.required_paths.len);
    for (p.required_paths, decoded.required_paths) |a, b| {
        try std.testing.expectEqualSlices(u8, a, b);
    }
    try std.testing.expectEqualSlices(u8, p.runner_build_id, decoded.runner_build_id);
    try std.testing.expectEqualSlices(u8, p.tokenizer, decoded.tokenizer);
    try std.testing.expectEqualSlices(u8, p.template, decoded.template);
    try std.testing.expectEqualSlices(u8, p.quant, decoded.quant);
    try std.testing.expectEqual(p.context_limit, decoded.context_limit);
    try std.testing.expectEqualSlices(u8, p.test_evidence, decoded.test_evidence);
    try std.testing.expectEqualSlices(u8, &p.signer, &decoded.signer);
    try std.testing.expectEqualSlices(u8, &p.signature, &decoded.signature);
    try std.testing.expect(try verifyProfileSignature(decoded, allocator));
}

test "runprofile: decode rejects bad domain tag" {
    const allocator = std.testing.allocator;
    const paths = [_][]const u8{"a"};
    const p = makeTestProfile(&paths);
    const bytes = try canonicalProfileBytes(allocator, p);
    defer allocator.free(bytes);
    const bad = try std.mem.join(allocator, "", &[_][]const u8{ "wrong-tag\n", bytes[RUN_PROFILE_DOMAIN.len + 1 ..] });
    defer allocator.free(bad);
    try std.testing.expectError(error.BadDomainTag, decodeProfile(allocator, bad));
}

test "runprofile: decode rejects wrong key order" {
    const allocator = std.testing.allocator;
    // Hand-build a profile with unsorted top-level keys.
    const top = [_]bencode.Value.DictEntry{
        .{ .key = "version", .value = .{ .integer = 1 } },
        .{ .key = "tokenizer", .value = .{ .string = "t" } },
        .{ .key = "test_evidence", .value = .{ .string = "e" } },
        .{ .key = "template", .value = .{ .string = "tpl" } },
        .{ .key = "signer", .value = .{ .string = &[_]u8{0x02} ** 32 } },
        .{ .key = "signature", .value = .{ .string = &[_]u8{0x03} ** 64 } },
        .{ .key = "runner_build_id", .value = .{ .string = "r" } },
        .{ .key = "required_paths", .value = .{ .list = &[_]bencode.Value{.{ .string = "a" }} } },
        .{ .key = "release_digest", .value = .{ .string = &[_]u8{0xAB} ** 32 } },
        .{ .key = "quant", .value = .{ .string = "q" } },
        .{ .key = "context_limit", .value = .{ .integer = 4096 } },
    };
    const body = try bencode.encode(allocator, .{ .dict = &top });
    defer allocator.free(body);
    const bytes = try std.mem.join(allocator, "", &[_][]const u8{ RUN_PROFILE_DOMAIN, "\n", body });
    defer allocator.free(bytes);
    try std.testing.expectError(error.BadKeyOrder, decodeProfile(allocator, bytes));
}

test "runprofile: decode rejects missing key" {
    const allocator = std.testing.allocator;
    // Drop "version" by hand-building a 10-key dict (key-count check fires).
    const top = [_]bencode.Value.DictEntry{
        .{ .key = "context_limit", .value = .{ .integer = 4096 } },
        .{ .key = "quant", .value = .{ .string = "q" } },
        .{ .key = "release_digest", .value = .{ .string = &[_]u8{0xAB} ** 32 } },
        .{ .key = "required_paths", .value = .{ .list = &[_]bencode.Value{.{ .string = "a" }} } },
        .{ .key = "runner_build_id", .value = .{ .string = "r" } },
        .{ .key = "signature", .value = .{ .string = &[_]u8{0x03} ** 64 } },
        .{ .key = "signer", .value = .{ .string = &[_]u8{0x02} ** 32 } },
        .{ .key = "template", .value = .{ .string = "tpl" } },
        .{ .key = "test_evidence", .value = .{ .string = "e" } },
        .{ .key = "tokenizer", .value = .{ .string = "t" } },
        // "version" intentionally missing
    };
    const body = try bencode.encode(allocator, .{ .dict = &top });
    defer allocator.free(body);
    const bytes = try std.mem.join(allocator, "", &[_][]const u8{ RUN_PROFILE_DOMAIN, "\n", body });
    defer allocator.free(bytes);
    try std.testing.expectError(error.BadKeyOrder, decodeProfile(allocator, bytes));
}

test "runprofile: decode rejects bad signature length" {
    const allocator = std.testing.allocator;
    const top = [_]bencode.Value.DictEntry{
        .{ .key = "context_limit", .value = .{ .integer = 4096 } },
        .{ .key = "quant", .value = .{ .string = "q" } },
        .{ .key = "release_digest", .value = .{ .string = &[_]u8{0xAB} ** 32 } },
        .{ .key = "required_paths", .value = .{ .list = &[_]bencode.Value{.{ .string = "a" }} } },
        .{ .key = "runner_build_id", .value = .{ .string = "r" } },
        .{ .key = "signature", .value = .{ .string = &[_]u8{0x03} ** 10 } }, // too short
        .{ .key = "signer", .value = .{ .string = &[_]u8{0x02} ** 32 } },
        .{ .key = "template", .value = .{ .string = "tpl" } },
        .{ .key = "test_evidence", .value = .{ .string = "e" } },
        .{ .key = "tokenizer", .value = .{ .string = "t" } },
        .{ .key = "version", .value = .{ .integer = 1 } },
    };
    const body = try bencode.encode(allocator, .{ .dict = &top });
    defer allocator.free(body);
    const bytes = try std.mem.join(allocator, "", &[_][]const u8{ RUN_PROFILE_DOMAIN, "\n", body });
    defer allocator.free(bytes);
    try std.testing.expectError(error.BadDigestLength, decodeProfile(allocator, bytes));
}
