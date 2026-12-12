//! Onion mirror and seed service (spec §2 "Onion mirror and seed", §8.1).
//!
//! A mirror is an operator-run store that serves one or more releases over
//! plain HTTP, optionally behind a Tor v3 hidden service. The store layout:
//!
//!   <root>/signer.hex        64 hex chars + newline, 0600 — the BIP-340 key
//!   <root>/snapshot.btr      signed snapshot record (this module's wire format)
//!   <root>/manifest.btr      signed manifest ENVELOPE: the canonical release
//!                            manifest bytes verbatim + a 64-byte signature
//!   <root>/descriptors/      canonical .torrent bytes, one file per release
//!   <root>/discovery/        <descriptor_hash_hex>.btr routing records
//!   <root>/files/            (optional) the seeded payload bytes
//!   <root>/onion_key.txt     (created by mirror-serve --onion persistent)
//!
//! Trust model: the snapshot and the manifest envelope are each signed by the
//! store's signer; load verifies BOTH signatures and that both name the same
//! signer as signer.hex. A client that fetches /manifest.btr verifies the
//! inner manifest with carl.manifest.verifySignature — the envelope exists so
//! the signature survives transport without re-canonicalization.
//!
//! The discovery records served here are unsigned ROUTING state (carl/onion.zig
//! `carl/discovery/v1`): they earn seeds only once the mirror serving them is
//! verified. When a live hidden service is fronting the mirror, the record for
//! a descriptor the mirror actually serves is overlaid with the mirror's own
//! onion host, so /discovery/<hash>.btr always advertises a reachable seed.

const std = @import("std");
const Allocator = std.mem.Allocator;
const bencode = @import("bencode.zig");
const secp = @import("secp.zig");
const manifest = @import("manifest.zig");
const metainfo = @import("metainfo.zig");
const onion = @import("onion.zig");
const http = @import("http.zig");
const tor_control = @import("tor_control.zig");

const log = std.log.scoped(.mirror);

pub const MIRROR_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Wire formats
// ---------------------------------------------------------------------------

/// Domain tag for the snapshot wire record.
pub const SNAPSHOT_DOMAIN: []const u8 = "carl/mirror-snapshot/v1";
/// Domain tag for snapshot signing bytes (record minus its signature key).
pub const SNAPSHOT_SIGN_DOMAIN: []const u8 = "carl/mirror-snapshot-sign/v1";
/// Domain tag for the manifest envelope (manifest.btr).
pub const ENVELOPE_DOMAIN: []const u8 = "carl/manifest-envelope/v1";

/// Store file/directory names (single source of truth for init + serve).
pub const SIGNER_FILE: []const u8 = "signer.hex";
pub const SNAPSHOT_FILE: []const u8 = "snapshot.btr";
pub const MANIFEST_FILE: []const u8 = "manifest.btr";
pub const ONION_KEY_FILE: []const u8 = "onion_key.txt";
pub const DESCRIPTORS_DIR: []const u8 = "descriptors";
pub const DISCOVERY_DIR: []const u8 = "discovery";
pub const FILES_DIR: []const u8 = "files";

/// Limits: descriptors are small .torrent files; cap per-file and total so a
/// hostile or misconfigured store can't balloon the loaded mirror.
pub const MAX_DESCRIPTOR_FILE: usize = 4 * 1024 * 1024;
pub const MAX_DESCRIPTOR_TOTAL: usize = 64 * 1024 * 1024;
pub const MAX_DISCOVERY_FILE: usize = 64 * 1024;
pub const MAX_DISCOVERY_FILES: usize = 4096;
pub const MAX_FILES_SERVE: usize = 256 * 1024 * 1024;
pub const MAX_SNAPSHOT: usize = 1024 * 1024;
pub const MAX_MANIFEST: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Snapshot record
// ---------------------------------------------------------------------------

/// One release the mirror serves: binds a manifest digest to its repo id and
/// immutable upstream revision (spec §3 identity triple).
pub const ReleaseRef = struct {
    /// SHA-256 of the canonical release manifest bytes.
    manifest_digest: [32]u8,
    repo_id: []const u8,
    /// 40-char lowercase hex upstream revision.
    upstream_revision: []const u8,

    pub fn deinit(self: ReleaseRef, allocator: Allocator) void {
        allocator.free(self.repo_id);
        allocator.free(self.upstream_revision);
    }
};

/// Signed snapshot: the mirror's published identity — which releases it
/// serves, when it published them, and who signed. Wire keys sorted:
/// published_at, releases, signature, signer, version.
pub const Snapshot = struct {
    version: u32,
    published_at: i64,
    releases: []ReleaseRef,
    signer: secp.PublicKey,
    signature: secp.Signature,

    pub fn deinit(self: Snapshot, allocator: Allocator) void {
        for (self.releases) |r| r.deinit(allocator);
        allocator.free(self.releases);
    }
};

pub const SnapshotError = error{
    UnsupportedVersion,
    EmptyField,
    ZeroDigest,
    ZeroSigner,
    ZeroSignature,
    EmptyReleases,
    UnsortedReleases,
    DuplicateRelease,
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    OutOfMemory,
};

fn isZero32(bytes: *const [32]u8) bool {
    for (bytes) |b| if (b != 0) return false;
    return true;
}

fn isZero64(bytes: *const [64]u8) bool {
    for (bytes) |b| if (b != 0) return false;
    return true;
}

pub fn validateSnapshot(s: Snapshot) SnapshotError!void {
    if (s.version != MIRROR_VERSION) return error.UnsupportedVersion;
    if (s.published_at <= 0) return error.EmptyField;
    if (s.releases.len == 0) return error.EmptyReleases;
    if (isZero32(&s.signer)) return error.ZeroSigner;
    if (isZero64(&s.signature)) return error.ZeroSignature;
    for (s.releases, 0..) |r, i| {
        if (isZero32(&r.manifest_digest)) return error.ZeroDigest;
        if (r.repo_id.len == 0 or r.upstream_revision.len == 0) return error.EmptyField;
        if (i == 0) continue;
        const prev = s.releases[i - 1];
        const ord = std.mem.order(u8, prev.repo_id, r.repo_id);
        if (ord == .eq) {
            if (std.mem.eql(u8, prev.upstream_revision, r.upstream_revision)) return error.DuplicateRelease;
            if (std.mem.order(u8, prev.upstream_revision, r.upstream_revision) != .lt) return error.UnsortedReleases;
        } else if (ord != .lt) {
            return error.UnsortedReleases;
        }
    }
}

/// Canonical wire bytes: SNAPSHOT_DOMAIN + "\n" + bencode dict with keys in
/// sorted order. `include_sig` toggles the signature key: true for the wire
/// record, false for the signing bytes (which use SNAPSHOT_SIGN_DOMAIN).
fn canonicalSnapshotBytesImpl(
    allocator: Allocator,
    s: Snapshot,
    domain: []const u8,
    include_sig: bool,
) (SnapshotError || error{OutOfMemory})![]u8 {
    var rel_vals = try allocator.alloc(bencode.Value, s.releases.len);
    defer allocator.free(rel_vals);
    for (s.releases, 0..) |r, i| {
        // Keys sorted: manifest_digest, repo_id, upstream_revision.
        var d = try allocator.alloc(bencode.Value.DictEntry, 3);
        d[0] = .{ .key = "manifest_digest", .value = .{ .string = &r.manifest_digest } };
        d[1] = .{ .key = "repo_id", .value = .{ .string = r.repo_id } };
        d[2] = .{ .key = "upstream_revision", .value = .{ .string = r.upstream_revision } };
        rel_vals[i] = .{ .dict = d };
    }

    const n: usize = if (include_sig) 5 else 4;
    var top = try allocator.alloc(bencode.Value.DictEntry, n);
    var idx: usize = 0;
    // Keys sorted: published_at, [releases, signature], signer, version.
    top[idx] = .{ .key = "published_at", .value = .{ .integer = s.published_at } };
    idx += 1;
    top[idx] = .{ .key = "releases", .value = .{ .list = rel_vals } };
    idx += 1;
    if (include_sig) {
        top[idx] = .{ .key = "signature", .value = .{ .string = &s.signature } };
        idx += 1;
    }
    top[idx] = .{ .key = "signer", .value = .{ .string = &s.signer } };
    idx += 1;
    top[idx] = .{ .key = "version", .value = .{ .integer = s.version } };

    const body = try bencode.encode(allocator, .{ .dict = top });
    defer allocator.free(body); // encode() copied everything; free on ALL paths
    allocator.free(top);
    for (rel_vals) |rv| if (rv == .dict) allocator.free(rv.dict);

    const out = try allocator.alloc(u8, domain.len + 1 + body.len);
    @memcpy(out[0..domain.len], domain);
    out[domain.len] = '\n';
    @memcpy(out[domain.len + 1 ..], body);
    return out;
}

pub fn canonicalSnapshotBytes(allocator: Allocator, s: Snapshot) (SnapshotError || error{OutOfMemory})![]u8 {
    return canonicalSnapshotBytesImpl(allocator, s, SNAPSHOT_DOMAIN, true);
}

/// Signing bytes: signing domain + record minus the signature key.
pub fn snapshotSigningBytes(allocator: Allocator, s: Snapshot) (SnapshotError || error{OutOfMemory})![]u8 {
    return canonicalSnapshotBytesImpl(allocator, s, SNAPSHOT_SIGN_DOMAIN, false);
}

pub fn snapshotSigningDigest(allocator: Allocator, s: Snapshot) (SnapshotError || error{OutOfMemory})![32]u8 {
    const bytes = try snapshotSigningBytes(allocator, s);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

pub fn signSnapshot(s: Snapshot, allocator: Allocator, sk: secp.SecretKey) (SnapshotError || secp.Error || error{OutOfMemory})!secp.Signature {
    const d = try snapshotSigningDigest(allocator, s);
    return secp.sign(sk, d, null);
}

pub fn verifySnapshot(s: Snapshot, allocator: Allocator) (SnapshotError || error{OutOfMemory})!bool {
    const d = try snapshotSigningDigest(allocator, s);
    return secp.verify(s.signature, &d, s.signer);
}

/// Decode a snapshot wire record. Strict: exact domain tag, exact key set in
/// canonical order, exact types, list sorted by (repo_id, upstream_revision).
pub fn decodeSnapshot(allocator: Allocator, bytes: []const u8) SnapshotError!Snapshot {
    if (bytes.len < SNAPSHOT_DOMAIN.len + 1) return error.BadDomainTag;
    if (!std.mem.eql(u8, bytes[0..SNAPSHOT_DOMAIN.len], SNAPSHOT_DOMAIN)) return error.BadDomainTag;
    if (bytes[SNAPSHOT_DOMAIN.len] != '\n') return error.BadDomainTag;

    var v = bencode.decode(allocator, bytes[SNAPSHOT_DOMAIN.len + 1 ..]) catch return error.BadStructure;
    defer v.deinit(allocator); // fields are duped before return; free on ALL paths
    const entries = switch (v) {
        .dict => |e| e,
        else => return error.BadStructure,
    };
    if (entries.len != 5) return error.BadStructure;

    // Canonical key order gate (misordered records die here, not as BadField).
    const want = [_][]const u8{ "published_at", "releases", "signature", "signer", "version" };
    for (entries, 0..) |e, i| {
        if (!std.mem.eql(u8, e.key, want[i])) return error.BadKeyOrder;
    }

    const published_at = entries[0].value.asInt() orelse return error.BadField;
    const rel_list = switch (entries[1].value) {
        .list => |l| l,
        else => return error.BadField,
    };
    const sig_str = entries[2].value.asString() orelse return error.BadField;
    if (sig_str.len != 64) return error.BadField;
    const signer_str = entries[3].value.asString() orelse return error.BadField;
    if (signer_str.len != 32) return error.BadField;
    const version = entries[4].value.asInt() orelse return error.BadField;
    if (version < 0 or version > std.math.maxInt(u32)) return error.BadField;

    var snap = Snapshot{
        .version = @intCast(version),
        .published_at = published_at,
        .releases = try allocator.alloc(ReleaseRef, rel_list.len),
        .signer = undefined,
        .signature = undefined,
    };
    errdefer {
        for (snap.releases) |r| r.deinit(allocator);
        allocator.free(snap.releases);
    }
    @memcpy(&snap.signer, signer_str);
    @memcpy(&snap.signature, sig_str);

    for (rel_list, 0..) |item, i| {
        const re = switch (item) {
            .dict => |d| d,
            else => return error.BadField,
        };
        if (re.len != 3) return error.BadField;
        // Entry key order: manifest_digest, repo_id, upstream_revision.
        const rwant = [_][]const u8{ "manifest_digest", "repo_id", "upstream_revision" };
        for (re, 0..) |e2, j| {
            if (!std.mem.eql(u8, e2.key, rwant[j])) return error.BadKeyOrder;
        }
        const dig = re[0].value.asString() orelse return error.BadField;
        if (dig.len != 32) return error.BadField;
        const rid = re[1].value.asString() orelse return error.BadField;
        const rev = re[2].value.asString() orelse return error.BadField;
        snap.releases[i] = .{
            .manifest_digest = undefined,
            .repo_id = try allocator.dupe(u8, rid),
            .upstream_revision = try allocator.dupe(u8, rev),
        };
        @memcpy(&snap.releases[i].manifest_digest, dig);
    }

    try validateSnapshot(snap);
    return snap;
}

// ---------------------------------------------------------------------------
// Manifest envelope (manifest.btr)
// ---------------------------------------------------------------------------

/// The manifest envelope: canonical release manifest bytes VERBATIM plus the
/// BIP-340 signature over manifest.digest(). Wire: ENVELOPE_DOMAIN + "\n" +
/// bencode dict {"manifest": <bytes>, "signature": <64B>} (keys sorted).
pub const Envelope = struct {
    manifest_bytes: []const u8,
    signature: secp.Signature,

    pub fn deinit(self: Envelope, allocator: Allocator) void {
        allocator.free(self.manifest_bytes);
    }
};

pub const EnvelopeError = error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    OutOfMemory,
};

pub fn encodeEnvelope(allocator: Allocator, manifest_bytes: []const u8, sig: secp.Signature) EnvelopeError![]u8 {
    const entries = [_]bencode.Value.DictEntry{
        .{ .key = "manifest", .value = .{ .string = manifest_bytes } },
        .{ .key = "signature", .value = .{ .string = &sig } },
    };
    const body = try bencode.encode(allocator, .{ .dict = &entries });
    defer allocator.free(body); // copied into out below; free on ALL paths
    const out = try allocator.alloc(u8, ENVELOPE_DOMAIN.len + 1 + body.len);
    @memcpy(out[0..ENVELOPE_DOMAIN.len], ENVELOPE_DOMAIN);
    out[ENVELOPE_DOMAIN.len] = '\n';
    @memcpy(out[ENVELOPE_DOMAIN.len + 1 ..], body);
    return out;
}

pub fn decodeEnvelope(allocator: Allocator, bytes: []const u8) EnvelopeError!Envelope {
    if (bytes.len < ENVELOPE_DOMAIN.len + 1) return error.BadDomainTag;
    if (!std.mem.eql(u8, bytes[0..ENVELOPE_DOMAIN.len], ENVELOPE_DOMAIN)) return error.BadDomainTag;
    if (bytes[ENVELOPE_DOMAIN.len] != '\n') return error.BadDomainTag;
    var v = bencode.decode(allocator, bytes[ENVELOPE_DOMAIN.len + 1 ..]) catch return error.BadStructure;
    defer v.deinit(allocator);
    const entries = switch (v) {
        .dict => |e| e,
        else => return error.BadStructure,
    };
    if (entries.len != 2) return error.BadStructure;
    if (!std.mem.eql(u8, entries[0].key, "manifest")) return error.BadKeyOrder;
    if (!std.mem.eql(u8, entries[1].key, "signature")) return error.BadKeyOrder;
    const mb = entries[0].value.asString() orelse return error.BadField;
    const sig = entries[1].value.asString() orelse return error.BadField;
    if (sig.len != 64) return error.BadField;
    var env = Envelope{
        .manifest_bytes = try allocator.dupe(u8, mb),
        .signature = undefined,
    };
    errdefer allocator.free(env.manifest_bytes);
    @memcpy(&env.signature, sig);
    return env;
}

/// Verify an envelope end-to-end: decode + verify the inner manifest with its
/// embedded signature (manifest.verifySignature re-canonicalizes internally,
/// but the stored bytes are what clients fetch — this ties the two together).
pub fn verifyEnvelope(allocator: Allocator, env: Envelope) (EnvelopeError || manifest.ValidationError || secp.Error || error{OutOfMemory})!bool {
    const inner = manifest.decode(allocator, env.manifest_bytes) catch return false;
    defer inner.deinit(allocator);
    return manifest.verifySignature(inner, allocator, env.signature) catch false;
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

pub const StoreError = error{
    MissingFile,
    BadSignerHex,
    BadSnapshot,
    BadManifest,
    BadSignature,
    MismatchedSigner,
    BadDescriptors,
    BadDiscovery,
    OutOfMemory,
};

pub const DescFile = struct {
    name: []const u8,
    bytes: []const u8,
    hash: [32]u8, // SHA-256 of the canonical torrent descriptor bytes
};

pub const DiscoveryFile = struct {
    name: []const u8, // "<descriptor_hash_hex>.btr"
    bytes: []const u8, // raw wire record (served verbatim or overlaid)
    hash: [32]u8, // decoded descriptor hash
};

pub const Store = struct {
    io: std.Io,
    allocator: Allocator,
    root: []const u8,

    sk: secp.SecretKey,
    signer: secp.PublicKey,

    snapshot: Snapshot,
    snapshot_bytes: []const u8, // wire bytes as stored (served byte-exact)
    envelope: Envelope,
    envelope_bytes: []const u8,
    release: manifest.Release,
    release_digest: [32]u8,

    descriptors: []DescFile,
    discovery: []DiscoveryFile,
    has_files_dir: bool,

    pub fn deinit(self: *Store, allocator: Allocator) void {
        self.snapshot.deinit(allocator);
        allocator.free(self.snapshot_bytes);
        self.envelope.deinit(allocator);
        allocator.free(self.envelope_bytes);
        self.release.deinit(allocator);
        for (self.descriptors) |d| {
            allocator.free(d.name);
            allocator.free(d.bytes);
        }
        allocator.free(self.descriptors);
        for (self.discovery) |d| {
            allocator.free(d.name);
            allocator.free(d.bytes);
        }
        allocator.free(self.discovery);
        allocator.free(self.root);
    }
};

fn readSmallFile(io: std.Io, allocator: Allocator, path: []const u8, cap: usize) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(cap));
}

/// Load + verify a mirror store. Fails fast on: missing signer/snapshot/
/// manifest, bad hex, undecodable or mis-signed records, signer mismatch
/// between signer.hex and the signed records, unreadable/oversized
/// descriptors, malformed discovery records.
pub fn loadStore(io: std.Io, allocator: Allocator, root: []const u8) !*Store {
    // Staged cleanup: fields are set progressively, so every error path must
    // free exactly what has been allocated so far — a blanket deinit would
    // free `undefined` fields and fault.
    const root_dup = try allocator.dupe(u8, root);
    errdefer allocator.free(root_dup);
    const store = try allocator.create(Store);
    errdefer allocator.destroy(store);
    store.* = .{
        .io = io,
        .allocator = allocator,
        .root = root_dup,
        .sk = undefined,
        .signer = undefined,
        .snapshot = undefined,
        .snapshot_bytes = undefined,
        .envelope = undefined,
        .envelope_bytes = undefined,
        .release = undefined,
        .release_digest = undefined,
        .descriptors = &.{},
        .discovery = &.{},
        .has_files_dir = false,
    };

    // 1. Signer key.
    const signer_path = try std.fs.path.join(allocator, &.{ root, SIGNER_FILE });
    defer allocator.free(signer_path);
    const signer_hex_raw = readSmallFile(io, allocator, signer_path, 128) catch return error.MissingFile;
    defer allocator.free(signer_hex_raw);
    var signer_hex_buf: [64]u8 = undefined;
    var hex_len: usize = 0;
    while (hex_len < signer_hex_raw.len and (signer_hex_raw[hex_len] == '\n' or signer_hex_raw[hex_len] == '\r' or signer_hex_raw[hex_len] == ' ')) hex_len += 1;
    var tail = signer_hex_raw[hex_len..];
    while (tail.len > 0 and (tail[tail.len - 1] == '\n' or tail[tail.len - 1] == '\r' or tail[tail.len - 1] == ' ')) tail = tail[0 .. tail.len - 1];
    if (tail.len != 64) return error.BadSignerHex;
    @memcpy(&signer_hex_buf, tail);
    // signer.hex stores the signer's PUBLIC key (x-only): the store verifies
    // records, it never re-signs, so no secret key lives in the store.
    secp.fromHex(&signer_hex_buf, &store.signer) catch return error.BadSignerHex;
    store.sk = undefined;

    // 2. Snapshot (wire + signature + signer identity).
    const snap_path = try std.fs.path.join(allocator, &.{ root, SNAPSHOT_FILE });
    defer allocator.free(snap_path);
    store.snapshot_bytes = readSmallFile(io, allocator, snap_path, 1024 * 1024) catch return error.MissingFile;
    errdefer allocator.free(store.snapshot_bytes);
    store.snapshot = decodeSnapshot(allocator, store.snapshot_bytes) catch return error.BadSnapshot;
    errdefer store.snapshot.deinit(allocator);
    if (!try verifySnapshot(store.snapshot, allocator)) return error.BadSignature;
    if (!std.mem.eql(u8, &store.snapshot.signer, &store.signer)) return error.MismatchedSigner;

    // 3. Manifest envelope (wire + inner verify + signer identity).
    const man_path = try std.fs.path.join(allocator, &.{ root, MANIFEST_FILE });
    defer allocator.free(man_path);
    store.envelope_bytes = readSmallFile(io, allocator, man_path, 4 * 1024 * 1024) catch return error.MissingFile;
    errdefer allocator.free(store.envelope_bytes);
    store.envelope = decodeEnvelope(allocator, store.envelope_bytes) catch return error.BadManifest;
    errdefer store.envelope.deinit(allocator);
    if (!try verifyEnvelope(allocator, store.envelope)) return error.BadSignature;
    store.release = manifest.decode(allocator, store.envelope.manifest_bytes) catch return error.BadManifest;
    errdefer store.release.deinit(allocator);
    if (!std.mem.eql(u8, &store.release.mirror_signer, &store.signer)) return error.MismatchedSigner;
    store.release_digest = manifest.digest(allocator, store.release) catch return error.OutOfMemory;

    // 4. Descriptors.
    store.descriptors = try loadDescriptors(io, allocator, root);
    errdefer {
        for (store.descriptors) |d| {
            allocator.free(d.name);
            allocator.free(d.bytes);
        }
        allocator.free(store.descriptors);
    }

    // 5. Discovery records.
    store.discovery = try loadDiscovery(io, allocator, root);
    errdefer {
        for (store.discovery) |d| {
            allocator.free(d.name);
            allocator.free(d.bytes);
        }
        allocator.free(store.discovery);
    }

    // 6. Optional files tree.
    const files_path = try std.fs.path.join(allocator, &.{ root, FILES_DIR });
    defer allocator.free(files_path);
    if (std.Io.Dir.cwd().statFile(io, files_path, .{})) |st| {
        store.has_files_dir = st.kind == .directory;
    } else |_| {}

    return store;
}

fn loadDescriptors(io: std.Io, allocator: Allocator, root: []const u8) ![]DescFile {
    const dir_path = try std.fs.path.join(allocator, &.{ root, DESCRIPTORS_DIR });
    defer allocator.free(dir_path);
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return &.{}, // fresh store: no descriptors yet
        else => return err,
    };
    defer dir.close(io);

    var out: std.ArrayList(DescFile) = .empty;
    errdefer {
        for (out.items) |d| {
            allocator.free(d.name);
            allocator.free(d.bytes);
        }
        out.deinit(allocator);
    }
    var total: usize = 0;
    var it = dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (entry.kind != .file) continue;
        if (entry.name[0] == '.') continue;
        const st = dir.statFile(io, entry.name, .{}) catch continue;
        if (st.size == 0 or st.size > MAX_DESCRIPTOR_FILE) return error.BadDescriptors;
        if (total + st.size > MAX_DESCRIPTOR_TOTAL) return error.BadDescriptors;
        const bytes = dir.readFileAlloc(io, entry.name, allocator, .limited(MAX_DESCRIPTOR_FILE)) catch return error.BadDescriptors;
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &hash, .{});
        try out.append(allocator, .{
            .name = try allocator.dupe(u8, entry.name),
            .bytes = bytes,
            .hash = hash,
        });
        total += @intCast(st.size);
    }
    // Deterministic order.
    std.mem.sort(DescFile, out.items, {}, struct {
        fn lt(_: void, a: DescFile, b: DescFile) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lt);
    return out.toOwnedSlice(allocator);
}

fn loadDiscovery(io: std.Io, allocator: Allocator, root: []const u8) ![]DiscoveryFile {
    const dir_path = try std.fs.path.join(allocator, &.{ root, DISCOVERY_DIR });
    defer allocator.free(dir_path);
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return &.{},
        else => return err,
    };
    defer dir.close(io);

    var out: std.ArrayList(DiscoveryFile) = .empty;
    errdefer {
        for (out.items) |d| {
            allocator.free(d.name);
            allocator.free(d.bytes);
        }
        out.deinit(allocator);
    }
    var it = dir.iterate();
    var count: usize = 0;
    while (it.next(io) catch null) |entry| {
        if (entry.kind != .file) continue;
        // Names must be "<64 lowercase hex>.btr".
        if (entry.name.len != 68) return error.BadDiscovery;
        if (!std.mem.endsWith(u8, entry.name, ".btr")) return error.BadDiscovery;
        var hash: [32]u8 = undefined;
        secp.fromHex(entry.name[0..64], &hash) catch return error.BadDiscovery;
        for (entry.name[0..64]) |c| {
            if (std.ascii.toLower(c) != c) return error.BadDiscovery;
        }
        if (count >= MAX_DISCOVERY_FILES) return error.BadDiscovery;
        const bytes = dir.readFileAlloc(io, entry.name, allocator, .limited(MAX_DISCOVERY_FILE)) catch return error.BadDiscovery;
        // Records must decode (routing state is strict, even unsigned).
        var rec = onion.decodeDiscovery(allocator, bytes) catch {
            allocator.free(bytes);
            return error.BadDiscovery;
        };
        defer rec.deinit(allocator);
        if (!std.mem.eql(u8, &rec.descriptor_hash, &hash)) {
            allocator.free(bytes);
            return error.BadDiscovery;
        }
        try out.append(allocator, .{
            .name = try allocator.dupe(u8, entry.name),
            .bytes = bytes,
            .hash = hash,
        });
        count += 1;
    }
    std.mem.sort(DiscoveryFile, out.items, {}, struct {
        fn lt(_: void, a: DiscoveryFile, b: DiscoveryFile) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lt);
    return out.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// HTTP routing (pure, testable without sockets)
// ---------------------------------------------------------------------------

pub const Response = struct {
    status: http.Status,
    content_type: []const u8,
    body: []const u8,
};

const JSON_CT = "application/json";
const OCTET_CT = "application/octet-stream";
const TORRENT_CT = "application/x-bittorrent";

fn appendJsonString(a: Allocator, buf: *std.ArrayList(u8), s: []const u8) !void {
    // Escapes the VALUE only; callers own the surrounding quotes.
    for (s) |c| {
        switch (c) {
            '"' => try buf.appendSlice(a, "\\\""),
            '\\' => try buf.appendSlice(a, "\\\\"),
            '\n' => try buf.appendSlice(a, "\\n"),
            '\r' => try buf.appendSlice(a, "\\r"),
            '\t' => try buf.appendSlice(a, "\\t"),
            else => {
                if (c < 0x20) {
                    // \u00XX escape (c < 0x20 so the top nibble is always 0/1)
                    const hexd = "0123456789abcdef";
                    var esc = [_]u8{ '\\', 'u', '0', '0', 0, 0 };
                    esc[4] = hexd[(c >> 4) & 0xf];
                    esc[5] = hexd[c & 0xf];
                    try buf.appendSlice(a, &esc);
                } else {
                    try buf.append(a, c);
                }
            },
        }
    }
}

fn hex64(hash: *const [32]u8) [64]u8 {
    var out: [64]u8 = undefined;
    secp.toHex(hash, &out);
    return out;
}

fn jsonError(a: Allocator, code: []const u8, detail: []const u8) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    try buf.appendSlice(a, "{\"error\":\"");
    try appendJsonString(a, &buf, code);
    try buf.appendSlice(a, "\",\"detail\":\"");
    try appendJsonString(a, &buf, detail);
    try buf.append(a, '"');
    try buf.appendSlice(a, "}");
    return buf.toOwnedSlice(a);
}

fn descriptorByHash(store: *const Store, hash: *const [32]u8) ?*const DescFile {
    for (store.descriptors) |*d| {
        if (std.mem.eql(u8, &d.hash, hash)) return d;
    }
    return null;
}

/// Parse a 64-char lowercase hex string into 32 bytes.
fn parseHex32(s: []const u8) ?[32]u8 {
    if (s.len != 64) return null;
    var out: [32]u8 = undefined;
    secp.fromHex(s, &out) catch return null;
    return out;
}

/// Relative path safety for /files/: no leading slash, no backslash, no
/// traversal components, no control characters (spec §3 path rules).
fn isSafeRelPath(p: []const u8) bool {
    if (p.len == 0 or p[0] == '/' or p[0] == '\\') return false;
    var it = std.mem.splitScalar(u8, p, '/');
    while (it.next()) |comp| {
        if (comp.len == 0) return false;
        if (std.mem.eql(u8, comp, "..")) return false;
        for (comp) |c| {
            if (c < 0x20 or c == 0x7f) return false;
        }
    }
    return true;
}

/// Route one request. `onion_host` (e.g. "xxxx.onion") is non-null when a
/// hidden service is fronting the mirror: discovery records for descriptors
/// the mirror serves are then overlaid with that endpoint. All returned memory
/// belongs to `a` (the per-request arena).
pub fn route(store: *const Store, method: []const u8, path: []const u8, onion_host: ?[]const u8, a: Allocator) !Response {
    const is_get = std.mem.eql(u8, method, "GET");
    const is_head = std.mem.eql(u8, method, "HEAD");
    if (!is_get and !is_head) {
        return .{ .status = .method_not_allowed, .content_type = JSON_CT, .body = try jsonError(a, "method_not_allowed", method) };
    }

    // Exact-match routing table. No percent-decoding, no trailing-slash
    // tolerance: the mirror's surface is small and must stay unambiguous.
    if (std.mem.eql(u8, path, "/")) {
        return .{ .status = .ok, .content_type = JSON_CT, .body = try buildIndex(store, onion_host, a) };
    }
    if (std.mem.eql(u8, path, "/health")) {
        return .{ .status = .ok, .content_type = JSON_CT, .body = "{\"status\":\"ok\"}" };
    }
    if (std.mem.eql(u8, path, "/" ++ SNAPSHOT_FILE)) {
        return .{ .status = .ok, .content_type = OCTET_CT, .body = store.snapshot_bytes };
    }
    if (std.mem.eql(u8, path, "/" ++ MANIFEST_FILE)) {
        return .{ .status = .ok, .content_type = OCTET_CT, .body = store.envelope_bytes };
    }
    if (std.mem.eql(u8, path, "/manifest.json")) {
        return .{ .status = .ok, .content_type = JSON_CT, .body = try buildManifestJson(store, onion_host, a) };
    }
    if (std.mem.eql(u8, path, "/" ++ DESCRIPTORS_DIR)) {
        return .{ .status = .ok, .content_type = JSON_CT, .body = try buildDescriptorsJson(store, a) };
    }
    if (std.mem.startsWith(u8, path, "/" ++ DESCRIPTORS_DIR ++ "/")) {
        const name = path[("/" ++ DESCRIPTORS_DIR ++ "/").len..];
        for (store.descriptors) |*d| {
            if (std.mem.eql(u8, d.name, name)) {
                return .{ .status = .ok, .content_type = TORRENT_CT, .body = d.bytes };
            }
        }
        return .{ .status = .not_found, .content_type = JSON_CT, .body = try jsonError(a, "not_found", name) };
    }
    if (std.mem.eql(u8, path, "/" ++ DISCOVERY_DIR)) {
        return .{ .status = .ok, .content_type = JSON_CT, .body = try buildDiscoveryJson(store, a) };
    }
    if (std.mem.startsWith(u8, path, "/" ++ DISCOVERY_DIR ++ "/") and std.mem.endsWith(u8, path, ".btr")) {
        const stem = path[("/" ++ DISCOVERY_DIR ++ "/").len .. path.len - ".btr".len];
        const hash = parseHex32(stem) orelse return .{ .status = .bad_request, .content_type = JSON_CT, .body = try jsonError(a, "bad_descriptor_hash", stem) };
        // Overlay: if the mirror serves this descriptor AND a live onion is
        // fronting it, advertise the live endpoint (spec §4: routing is
        // metadata; identity is the descriptor hash).
        if (onion_host != null and descriptorByHash(store, &hash) != null) {
            var ep_buf: [64]u8 = undefined;
            const ep = std.fmt.bufPrint(&ep_buf, "{s}", .{onion_host.?}) catch unreachable;
            var onions = [_][]const u8{ep};
            const overlay = try onion.encodeDiscovery(.{
                .descriptor_hash = hash,
                .seed_onions = &onions,
            }, a);
            return .{ .status = .ok, .content_type = OCTET_CT, .body = overlay };
        }
        for (store.discovery) |*d| {
            // stem ++ ".btr" would need a comptime-known length; compare in parts.
            if (d.name.len == stem.len + ".btr".len and
                std.mem.eql(u8, d.name[0..stem.len], stem) and
                std.mem.eql(u8, d.name[stem.len..], ".btr"))
            {
                return .{ .status = .ok, .content_type = OCTET_CT, .body = d.bytes };
            }
        }
        return .{ .status = .not_found, .content_type = JSON_CT, .body = try jsonError(a, "not_found", stem) };
    }
    if (std.mem.startsWith(u8, path, "/" ++ FILES_DIR ++ "/")) {
        if (!store.has_files_dir) return .{ .status = .not_found, .content_type = JSON_CT, .body = try jsonError(a, "not_found", path) };
        const rel = path[("/" ++ FILES_DIR ++ "/").len..];
        if (!isSafeRelPath(rel)) return .{ .status = .bad_request, .content_type = JSON_CT, .body = try jsonError(a, "unsafe_path", rel) };
        const full = try std.fs.path.join(a, &.{ store.root, FILES_DIR, rel });
        defer a.free(full);
        const st = std.Io.Dir.cwd().statFile(store.io, full, .{}) catch return .{ .status = .not_found, .content_type = JSON_CT, .body = try jsonError(a, "not_found", rel) };
        if (st.kind != .file or st.size == 0 or st.size > MAX_FILES_SERVE) {
            return .{ .status = .not_found, .content_type = JSON_CT, .body = try jsonError(a, "not_found", rel) };
        }
        const bytes = std.Io.Dir.cwd().readFileAlloc(store.io, full, a, .limited(MAX_FILES_SERVE)) catch {
            return .{ .status = .internal_error, .content_type = JSON_CT, .body = try jsonError(a, "read_failed", rel) };
        };
        return .{ .status = .ok, .content_type = OCTET_CT, .body = bytes };
    }

    return .{ .status = .not_found, .content_type = JSON_CT, .body = try jsonError(a, "not_found", path) };
}

// ---------------------------------------------------------------------------
// JSON builders (index, manifest.json, descriptors, discovery listings)
// ---------------------------------------------------------------------------

fn redistributionName(r: manifest.Redistribution) []const u8 {
    return switch (r) {
        .allowed => "allowed",
        .gated => "gated",
        .restricted => "restricted",
        .unknown => "unknown",
    };
}

fn digestSourceName(d: manifest.DigestSource) []const u8 {
    return switch (d) {
        .pinned_upstream => "pinned_upstream",
        .mirror_observation => "mirror_observation",
    };
}

fn appendNum(a: Allocator, buf: *std.ArrayList(u8), comptime fmt: []const u8, args: anytype) !void {
    var b: [64]u8 = undefined;
    const s = std.fmt.bufPrint(&b, fmt, args) catch unreachable;
    try buf.appendSlice(a, s);
}

/// Append `,"key":"<hex>"` for a 32-byte hash.
fn appendHexField(a: Allocator, buf: *std.ArrayList(u8), key: []const u8, hash: *const [32]u8) !void {
    try buf.appendSlice(a, ",\"");
    try appendJsonString(a, buf, key);
    try buf.appendSlice(a, "\":\"");
    const hex = hex64(hash);
    try buf.appendSlice(a, &hex);
    try buf.append(a, '"');
}

fn buildIndex(store: *const Store, onion_host: ?[]const u8, a: Allocator) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(a);
    try buf.appendSlice(a, "{\"version\":");
    try appendNum(a, &buf, "{d}", .{store.snapshot.version});
    try buf.appendSlice(a, ",\"signer\":\"");
    const signer_hex = hex64(&store.signer);
    try buf.appendSlice(a, &signer_hex);
    try buf.appendSlice(a, "\",\"published_at\":");
    try appendNum(a, &buf, "{d}", .{store.snapshot.published_at});
    if (onion_host) |oh| {
        try buf.appendSlice(a, ",\"onion\":\"");
        try appendJsonString(a, &buf, oh);
        try buf.append(a, '"');
    }
    try buf.appendSlice(a, ",\"releases\":[");
    for (store.snapshot.releases, 0..) |r, i| {
        if (i != 0) try buf.append(a, ',');
        try buf.appendSlice(a, "{\"manifest_digest\":\"");
        const dh = hex64(&r.manifest_digest);
        try buf.appendSlice(a, &dh);
        try buf.appendSlice(a, "\",\"repo_id\":\"");
        try appendJsonString(a, &buf, r.repo_id);
        try buf.appendSlice(a, "\",\"upstream_revision\":\"");
        try appendJsonString(a, &buf, r.upstream_revision);
        try buf.appendSlice(a, "\"}");
    }
    try buf.appendSlice(a, "],\"descriptors\":[");
    for (store.descriptors, 0..) |d, i| {
        if (i != 0) try buf.append(a, ',');
        try buf.appendSlice(a, "{\"name\":\"");
        try appendJsonString(a, &buf, d.name);
        try appendHexField(a, &buf, "sha256", &d.hash);
        try buf.appendSlice(a, ",\"byte_length\":");
        try appendNum(a, &buf, "{d}", .{d.bytes.len});
        try buf.append(a, '}');
    }
    try buf.appendSlice(a, "],\"discovery\":[");
    for (store.discovery, 0..) |d, i| {
        if (i != 0) try buf.append(a, ',');
        try buf.appendSlice(a, "{\"name\":\"");
        try appendJsonString(a, &buf, d.name);
        try appendHexField(a, &buf, "descriptor_hash", &d.hash);
        try buf.append(a, '}');
    }
    try buf.appendSlice(a, "]}");
    return buf.toOwnedSlice(a);
}

fn buildManifestJson(store: *const Store, onion_host: ?[]const u8, a: Allocator) ![]u8 {
    const r = &store.release;
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(a);
    try buf.appendSlice(a, "{\"version\":");
    try appendNum(a, &buf, "{d}", .{r.version});
    try buf.appendSlice(a, ",\"provider\":\"");
    try appendJsonString(a, &buf, r.provider);
    try buf.appendSlice(a, "\",\"repo_id\":\"");
    try appendJsonString(a, &buf, r.repo_id);
    try buf.appendSlice(a, "\",\"upstream_revision\":\"");
    try appendJsonString(a, &buf, r.upstream_revision);
    try buf.appendSlice(a, "\",\"published_at\":");
    try appendNum(a, &buf, "{d}", .{r.published_at});
    try buf.appendSlice(a, ",\"mirror_signer\":\"");
    const ms = hex64(&r.mirror_signer);
    try buf.appendSlice(a, &ms);
    try buf.appendSlice(a, "\",\"license\":\"");
    try appendJsonString(a, &buf, r.license);
    try buf.appendSlice(a, "\",\"redistribution\":\"");
    try buf.appendSlice(a, redistributionName(r.redistribution));
    try buf.appendSlice(a, "\",\"manifest_digest\":\"");
    const md = hex64(&store.release_digest);
    try buf.appendSlice(a, &md);
    try buf.append(a, '"');
    if (onion_host) |oh| {
        try buf.appendSlice(a, ",\"served_by\":\"");
        try appendJsonString(a, &buf, oh);
        try buf.append(a, '"');
    }
    try buf.appendSlice(a, ",\"entries\":[");
    for (r.entries, 0..) |e, i| {
        if (i != 0) try buf.append(a, ',');
        try buf.appendSlice(a, "{\"path\":\"");
        try appendJsonString(a, &buf, e.path);
        try buf.appendSlice(a, "\",\"byte_length\":");
        try appendNum(a, &buf, "{d}", .{e.byte_length});
        try appendHexField(a, &buf, "sha256", &e.sha256);
        try appendHexField(a, &buf, "torrent_descriptor_hash", &e.torrent_descriptor_hash);
        try buf.appendSlice(a, ",\"digest_source\":\"");
        try buf.appendSlice(a, digestSourceName(e.digest_source));
        try buf.appendSlice(a, "\"}");
    }
    try buf.appendSlice(a, "]}");
    return buf.toOwnedSlice(a);
}

fn buildDescriptorsJson(store: *const Store, a: Allocator) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(a);
    try buf.appendSlice(a, "{\"descriptors\":[");
    for (store.descriptors, 0..) |d, i| {
        if (i != 0) try buf.append(a, ',');
        try buf.appendSlice(a, "{\"name\":\"");
        try appendJsonString(a, &buf, d.name);
        try appendHexField(a, &buf, "sha256", &d.hash);
        try buf.appendSlice(a, ",\"byte_length\":");
        try appendNum(a, &buf, "{d}", .{d.bytes.len});
        try buf.append(a, '}');
    }
    try buf.appendSlice(a, "]}");
    return buf.toOwnedSlice(a);
}

fn buildDiscoveryJson(store: *const Store, a: Allocator) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(a);
    try buf.appendSlice(a, "{\"discovery\":[");
    for (store.discovery, 0..) |d, i| {
        if (i != 0) try buf.append(a, ',');
        try buf.appendSlice(a, "{\"name\":\"");
        try appendJsonString(a, &buf, d.name);
        try appendHexField(a, &buf, "descriptor_hash", &d.hash);
        try buf.append(a, '}');
    }
    try buf.appendSlice(a, "]}");
    return buf.toOwnedSlice(a);
}

// ---------------------------------------------------------------------------
// Store initialization (operator tooling: `carl mirror init`)
// ---------------------------------------------------------------------------

pub const InitOptions = struct {
    root: []const u8,
    /// Path to canonical release manifest wire bytes (manifest.zig output).
    manifest_path: []const u8,
    /// BIP-340 secret key; its public key MUST equal manifest.mirror_signer.
    sk: secp.SecretKey,
    /// Canonical .torrent files to register (copied into descriptors/).
    descriptor_paths: []const []const u8 = &.{},
    /// carl/discovery/v1 records to register (copied into discovery/ under
    /// their canonical <descriptor_hash_hex>.btr names).
    discovery_paths: []const []const u8 = &.{},
};

pub const InitResult = struct {
    signer: secp.PublicKey,
    release_digest: [32]u8,
    repo_id: []const u8, // owned
    upstream_revision: []const u8, // owned
    descriptor_count: usize,
    discovery_count: usize,

    pub fn deinit(self: InitResult, a: Allocator) void {
        a.free(self.repo_id);
        a.free(self.upstream_revision);
    }
};

fn writeFileBytes(io: std.Io, path: []const u8, bytes: []const u8) !void {
    var file = try std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, bytes);
}

/// Create + populate a mirror store from an operator-supplied manifest.
/// Verifies the signer binding BEFORE writing anything: a manifest signed by
/// a different key than --sk is rejected (SignerMismatch), so a store can
/// never come into existence half-bound.
pub fn initStore(io: std.Io, allocator: Allocator, opts: InitOptions) !InitResult {
    // 1. Manifest: read, decode, bind signer.
    const manifest_bytes = readSmallFile(io, allocator, opts.manifest_path, 4 * 1024 * 1024) catch return error.BadManifest;
    defer allocator.free(manifest_bytes);
    const release = manifest.decode(allocator, manifest_bytes) catch return error.BadManifest;
    defer release.deinit(allocator);
    const sk = opts.sk;
    const pk = secp.publicKeyFromSecret(sk) catch return error.SignerMismatch;
    if (!std.mem.eql(u8, &pk, &release.mirror_signer)) return error.SignerMismatch;

    // 2. Directory layout.
    const des_dir = try std.fs.path.join(allocator, &.{ opts.root, DESCRIPTORS_DIR });
    defer allocator.free(des_dir);
    const disc_dir = try std.fs.path.join(allocator, &.{ opts.root, DISCOVERY_DIR });
    defer allocator.free(disc_dir);
    for ([_][]const u8{ opts.root, des_dir, disc_dir }) |dir| {
        std.Io.Dir.cwd().createDirPath(io, dir) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
    }

    // 3. signer.hex
    var signer_hex: [64]u8 = undefined;
    secp.toHex(&pk, &signer_hex);
    var signer_out: [65]u8 = undefined;
    @memcpy(signer_out[0..64], &signer_hex);
    signer_out[64] = '\n';
    const signer_path = try std.fs.path.join(allocator, &.{ opts.root, SIGNER_FILE });
    defer allocator.free(signer_path);
    try writeFileBytes(io, signer_path, &signer_out);

    // 4. manifest.btr (envelope: canonical bytes verbatim + signature).
    const sig = manifest.sign(release, allocator, sk) catch return error.BadManifest;
    const env_bytes = try encodeEnvelope(allocator, manifest_bytes, sig);
    defer allocator.free(env_bytes);
    const man_path = try std.fs.path.join(allocator, &.{ opts.root, MANIFEST_FILE });
    defer allocator.free(man_path);
    try writeFileBytes(io, man_path, env_bytes);

    // 5. snapshot.btr (signed mirror identity: one release ref).
    const digest = manifest.digest(allocator, release) catch return error.OutOfMemory;
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    var snap = Snapshot{
        .version = MIRROR_VERSION,
        .published_at = now,
        .releases = try allocator.alloc(ReleaseRef, 1),
        .signer = pk,
        .signature = undefined,
    };
    snap.releases[0] = .{
        .manifest_digest = digest,
        .repo_id = try allocator.dupe(u8, release.repo_id),
        .upstream_revision = try allocator.dupe(u8, release.upstream_revision),
    };
    // snap is local: only snap_bytes + snap.signature survive this fn.
    defer snap.deinit(allocator);
    snap.signature = try signSnapshot(snap, allocator, sk);
    const snap_bytes = try canonicalSnapshotBytes(allocator, snap);
    defer allocator.free(snap_bytes);
    const snap_path = try std.fs.path.join(allocator, &.{ opts.root, SNAPSHOT_FILE });
    defer allocator.free(snap_path);
    try writeFileBytes(io, snap_path, snap_bytes);

    // 6. Descriptors: validate as real torrents, copy under safe basenames.
    var desc_count: usize = 0;
    for (opts.descriptor_paths) |dpath| {
        const bytes = readSmallFile(io, allocator, dpath, MAX_DESCRIPTOR_FILE) catch return error.BadDescriptor;
        defer allocator.free(bytes);
        if (bytes.len == 0) return error.BadDescriptor;
        var mi = metainfo.parse(allocator, bytes) catch return error.BadDescriptor;
        mi.deinit(allocator);
        const base = std.fs.path.basename(dpath);
        if (base.len == 0 or std.mem.eql(u8, base, ".") or std.mem.eql(u8, base, "..")) return error.BadDescriptor;
        for (base) |c| {
            if (c == '/' or c == '\\' or c < 0x20) return error.BadDescriptor;
        }
        const target = try std.fs.path.join(allocator, &.{ des_dir, base });
        defer allocator.free(target);
        try writeFileBytes(io, target, bytes);
        desc_count += 1;
    }

    // 7. Discovery records: validate wire, copy under canonical names.
    var disc_count: usize = 0;
    for (opts.discovery_paths) |rpath| {
        const bytes = readSmallFile(io, allocator, rpath, MAX_DISCOVERY_FILE) catch return error.BadDiscovery;
        defer allocator.free(bytes);
        var rec = onion.decodeDiscovery(allocator, bytes) catch return error.BadDiscovery;
        defer rec.deinit(allocator);
        var hex: [64]u8 = undefined;
        secp.toHex(&rec.descriptor_hash, &hex);
        const name = try std.fmt.allocPrint(allocator, "{s}.btr", .{hex});
        defer allocator.free(name);
        const target = try std.fs.path.join(allocator, &.{ disc_dir, name });
        defer allocator.free(target);
        try writeFileBytes(io, target, bytes);
        disc_count += 1;
    }

    return .{
        .signer = pk,
        .release_digest = digest,
        .repo_id = try allocator.dupe(u8, release.repo_id),
        .upstream_revision = try allocator.dupe(u8, release.upstream_revision),
        .descriptor_count = desc_count,
        .discovery_count = disc_count,
    };
}

// ---------------------------------------------------------------------------
// Publish: replace the store's manifest + snapshot atomically
// ---------------------------------------------------------------------------

/// Atomic file write: temp file + rename, so a crash mid-write never leaves
/// a torn signed record (same posture as drive.zig's state writer).
pub fn writeFileAtomic(io: std.Io, path: []const u8, data: []const u8) !void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&buf, "{s}.tmp", .{path});
    const cwd = std.Io.Dir.cwd();
    {
        const f = try cwd.createFile(io, tmp, .{ .truncate = true });
        defer f.close(io);
        try f.writeStreamingAll(io, data);
    }
    try std.Io.Dir.rename(cwd, tmp, cwd, path, io);
}

pub const PublishResult = struct {
    /// Caller owns these (allocator-duped).
    repo_id: []const u8,
    upstream_revision: []const u8,
    release_digest: [32]u8,
    signer: [32]u8,
};

/// Publish a new manifest into an existing store:
///   1. decode + signature-verify the manifest envelope (fail closed),
///   2. bind: the manifest's mirror_signer MUST equal the store snapshot's
///      signer, and --sk MUST derive that same pubkey (SignerMismatch /
///      KeyMismatch otherwise — nothing is written),
///   3. atomically replace manifest.btr, and replace-or-append this repo's
///      ReleaseRef in a freshly re-signed snapshot.btr (latest revision wins
///      per repo_id; snapshot.published_at follows the release).
pub fn publishManifest(
    io: std.Io,
    allocator: Allocator,
    root: []const u8,
    manifest_path: []const u8,
    sk: secp.SecretKey,
) !PublishResult {
    // Snapshot first: a store without one is SnapshotMissing regardless of
    // what the manifest file looks like.
    const snap_path = try std.fs.path.join(allocator, &.{ root, SNAPSHOT_FILE });
    defer allocator.free(snap_path);
    const snap_bytes = readSmallFile(io, allocator, snap_path, MAX_SNAPSHOT) catch
        return error.SnapshotMissing;
    defer allocator.free(snap_bytes);
    var snap = try decodeSnapshot(allocator, snap_bytes);
    defer snap.deinit(allocator); // success path included: caller gets fresh copies below

    const man_bytes = try readSmallFile(io, allocator, manifest_path, MAX_MANIFEST);
    defer allocator.free(man_bytes);

    // Accept either wire form: a signed envelope (manifest.btr's own format)
    // or a raw canonical manifest (what `mirror init` consumes). The envelope
    // form carries its signature and gets it verified; the raw form is bound
    // by the signer checks below plus --sk, and gets wrapped into an envelope
    // on write so manifest.btr stays a signed record.
    var env = decodeEnvelope(allocator, man_bytes) catch null;
    var release: manifest.Release = undefined;
    if (env) |*e| {
        defer e.deinit(allocator);
        if (!try verifyEnvelope(allocator, e.*)) return error.BadSignature;
        release = try manifest.decode(allocator, e.manifest_bytes);
    } else {
        release = try manifest.decode(allocator, man_bytes);
    }
    defer release.deinit(allocator);

    if (!std.mem.eql(u8, &snap.signer, &release.mirror_signer)) return error.SignerMismatch;
    const pk = try secp.publicKeyFromSecret(sk);
    if (!std.mem.eql(u8, &pk, &snap.signer)) return error.KeyMismatch;

    var man_out: []u8 = man_bytes; // envelope form: stored verbatim (sig intact)
    var man_out_owned = false;
    if (env == null) {
        const sig = try manifest.sign(release, allocator, sk);
        man_out = try encodeEnvelope(allocator, man_bytes, sig);
        man_out_owned = true;
    }
    defer if (man_out_owned) allocator.free(man_out);

    const digest = try manifest.digest(allocator, release);
    const ref = ReleaseRef{
        .manifest_digest = digest,
        .repo_id = try allocator.dupe(u8, release.repo_id),
        .upstream_revision = try allocator.dupe(u8, release.upstream_revision),
    };
    var replaced = false;
    for (snap.releases) |*old| {
        if (std.mem.eql(u8, old.repo_id, ref.repo_id)) {
            old.deinit(allocator);
            old.* = ref;
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        var list: std.ArrayList(ReleaseRef) = .empty;
        try list.appendSlice(allocator, snap.releases);
        try list.append(allocator, ref);
        snap.releases = try list.toOwnedSlice(allocator);
    }
    snap.published_at = @intCast(release.published_at);

    snap.signature = try signSnapshot(snap, allocator, sk);
    const new_snap = try canonicalSnapshotBytes(allocator, snap);
    defer allocator.free(new_snap);
    const man_path_out = try std.fs.path.join(allocator, &.{ root, MANIFEST_FILE });
    defer allocator.free(man_path_out);
    try writeFileAtomic(io, man_path_out, man_out);
    try writeFileAtomic(io, snap_path, new_snap);

    // Caller-owned fresh copies: the snapshot (and everything moved into it)
    // is released by the defer above before this fn returns.
    const out_repo = try allocator.dupe(u8, ref.repo_id);
    errdefer allocator.free(out_repo);
    const out_rev = try allocator.dupe(u8, ref.upstream_revision);
    errdefer allocator.free(out_rev);

    return .{
        .repo_id = out_repo,
        .upstream_revision = out_rev,
        .release_digest = digest,
        .signer = pk,
    };
}

// ---------------------------------------------------------------------------
// HTTP server (loopback; a Tor hidden service can front it — spec §2)
// ---------------------------------------------------------------------------

/// Cap on concurrent mirror connections (same posture as the daemon API).
pub const max_conns: u32 = 64;

var mirror_shutdown = std.atomic.Value(bool).init(false);

fn mirrorSigint(_: std.posix.SIG) callconv(.c) void {
    mirror_shutdown.store(true, .release);
}

const ConnCtx = struct {
    io: std.Io,
    allocator: Allocator,
    store: *const Store,
    onion_host: ?[]const u8,
    stream: std.Io.net.Stream,
    conns: *std.atomic.Value(u32),
};

fn writeOut(ctx: ConnCtx, out: []const u8) void {
    var writer_buf: [16384]u8 = undefined;
    var writer = ctx.stream.writer(ctx.io, &writer_buf);
    writer.interface.writeAll(out) catch {};
    writer.interface.flush() catch {};
}

/// HEAD: same headers as GET, zero body, but Content-Length describes the
/// body a GET would return (RFC 9110 §9.3.2).
fn headResponse(a: Allocator, resp: Response) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(a);
    var line: [64]u8 = undefined;
    const status_line = std.fmt.bufPrint(&line, "HTTP/1.1 {d} {s}\r\n", .{ @intFromEnum(resp.status), resp.status.reason() }) catch unreachable;
    try buf.appendSlice(a, status_line);
    try buf.appendSlice(a, "Content-Type: ");
    try buf.appendSlice(a, resp.content_type);
    try buf.appendSlice(a, "\r\n");
    var clen: [48]u8 = undefined;
    const clen_line = std.fmt.bufPrint(&clen, "Content-Length: {d}\r\n", .{resp.body.len}) catch unreachable;
    try buf.appendSlice(a, clen_line);
    try buf.appendSlice(a, "Connection: close\r\n\r\n");
    return buf.toOwnedSlice(a);
}

fn serveConn(ctx: ConnCtx) void {
    defer ctx.stream.close(ctx.io);
    defer _ = ctx.conns.fetchSub(1, .monotonic);

    var arena = std.heap.ArenaAllocator.init(ctx.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // Read until the header block is complete (the mirror surface is
    // GET/HEAD only — no bodies to consume).
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    var reader_buf: [4096]u8 = undefined;
    var reader = ctx.stream.reader(ctx.io, &reader_buf);
    var tmp: [8192]u8 = undefined;
    while (std.mem.indexOf(u8, buf.items, "\r\n\r\n") == null) {
        var slices = [_][]u8{tmp[0..]};
        const n = reader.interface.readVec(&slices) catch return;
        if (n == 0) return;
        buf.appendSlice(a, tmp[0..n]) catch return;
        if (buf.items.len > 256 * 1024) return;
    }
    const req = http.parse(buf.items) catch return;
    const is_head = std.mem.eql(u8, req.method, "HEAD");
    const resp = route(ctx.store, req.method, req.path, ctx.onion_host, a) catch {
        const err_body = jsonError(a, "internal_error", "route_failed") catch return;
        writeOut(ctx, http.response(a, .internal_error, JSON_CT, err_body) catch return);
        return;
    };
    const out = if (is_head) headResponse(a, resp) catch return else http.response(a, resp.status, resp.content_type, resp.body) catch return;
    writeOut(ctx, out);
}

pub const ServeOptions = struct {
    io: std.Io,
    allocator: Allocator,
    store: *const Store,
    /// Loopback port to bind (the hidden service, if any, forwards here).
    port: u16,
    /// Live hidden-service onion host, when one fronts this mirror.
    onion_host: ?[]const u8 = null,
};

/// Bind 127.0.0.1:port and serve the mirror until SIGINT. One thread per
/// connection, capped at max_conns (daemon API posture). Blocking.
pub fn serve(opts: ServeOptions) !void {
    const act = std.posix.Sigaction{
        .handler = .{ .handler = mirrorSigint },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);

    const addr: std.Io.net.IpAddress = .{
        .ip4 = .{
            .bytes = .{ 127, 0, 0, 1 },
            .port = opts.port,
        },
    };
    var server = try addr.listen(opts.io, .{ .reuse_address = true });
    defer server.deinit(opts.io);

    var conns = std.atomic.Value(u32).init(0);
    var pfd = [_]std.posix.pollfd{.{ .fd = server.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    while (!mirror_shutdown.load(.acquire)) {
        const ready = std.posix.poll(&pfd, 500) catch 0;
        if (ready == 0) continue;
        const conn = server.accept(opts.io) catch continue;
        if (conns.fetchAdd(1, .monotonic) >= max_conns) {
            _ = conns.fetchSub(1, .monotonic);
            conn.close(opts.io);
            continue;
        }
        const ctx = ConnCtx{
            .io = opts.io,
            .allocator = opts.allocator,
            .store = opts.store,
            .onion_host = opts.onion_host,
            .stream = conn,
            .conns = &conns,
        };
        if (std.Thread.spawn(.{}, serveConn, .{ctx})) |p| {
            p.detach();
        } else |_| {
            _ = conns.fetchSub(1, .monotonic);
            conn.close(opts.io);
            log.warn("connection thread spawn failed", .{});
            continue;
        }
    }
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;

/// 56-char valid v3 body (same fixture as onion.zig tests).
const body56 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";

fn mkRelease(a: Allocator, sk: secp.SecretKey) !manifest.Release {
    const pk = try secp.publicKeyFromSecret(sk);
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("mirror-fixture-payload", &sha, .{});
    var tdh: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("mirror-fixture-torrent", &tdh, .{});
    const entries = try a.alloc(manifest.Entry, 1);
    entries[0] = .{
        .path = try a.dupe(u8, "fixture.bin"),
        .byte_length = 22,
        .sha256 = sha,
        .torrent_descriptor_hash = tdh,
        .digest_source = .mirror_observation,
    };
    return .{
        .version = 1,
        // Release.deinit frees these strings — they must be allocator-owned,
        // not comptime literals.
        .provider = try a.dupe(u8, "carl-fleet-e2e"),
        .repo_id = try a.dupe(u8, "staccs/e2e-fixture"),
        .upstream_revision = try a.dupe(u8, "0123456789abcdef0123456789abcdef01234567"),
        .published_at = 1765411200,
        .mirror_signer = pk,
        .license = try a.dupe(u8, "MIT"),
        .redistribution = .allowed,
        .entries = entries,
    };
}

/// In-memory store wired for route() tests (no disk, no sockets).
fn mkStore(a: Allocator) !*Store {
    const sk: secp.SecretKey = .{0x11} ** 32;
    const pk = try secp.publicKeyFromSecret(sk);
    const release = try mkRelease(a, sk);
    const man_bytes = try manifest.canonicalBytes(a, release);
    defer a.free(man_bytes);
    const sig = try manifest.sign(release, a, sk);
    const env_bytes = try encodeEnvelope(a, man_bytes, sig);
    const env = try decodeEnvelope(a, env_bytes);
    errdefer a.free(env_bytes);

    const digest = try manifest.digest(a, release);
    var snap = Snapshot{
        .version = MIRROR_VERSION,
        .published_at = 1765411200,
        .releases = try a.alloc(ReleaseRef, 1),
        .signer = pk,
        .signature = undefined,
    };
    snap.releases[0] = .{
        .manifest_digest = digest,
        .repo_id = try a.dupe(u8, release.repo_id),
        .upstream_revision = try a.dupe(u8, release.upstream_revision),
    };
    snap.signature = try signSnapshot(snap, a, sk);
    const snap_bytes = try canonicalSnapshotBytes(a, snap);

    // One descriptor + one discovery record bound to its hash.
    var desc_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("fake-torrent-bytes", &desc_hash, .{});
    const descriptors = try a.alloc(DescFile, 1);
    descriptors[0] = .{
        .name = try a.dupe(u8, "fixture.torrent"),
        .bytes = try a.dupe(u8, "fake-torrent-bytes"),
        .hash = desc_hash,
    };
    const ep = try std.fmt.allocPrint(a, "{s}.onion", .{body56});
    defer a.free(ep); // encodeDiscovery copies it; the store keeps no reference
    var onions = [_][]const u8{ep};
    const disc_wire = try onion.encodeDiscovery(.{
        .descriptor_hash = desc_hash,
        .seed_onions = &onions,
    }, a);
    const discovery = try a.alloc(DiscoveryFile, 1);
    var disc_hex: [64]u8 = undefined;
    secp.toHex(&desc_hash, &disc_hex);
    const disc_name = try std.fmt.allocPrint(a, "{s}.btr", .{disc_hex});
    discovery[0] = .{
        .name = disc_name,
        .bytes = disc_wire,
        .hash = desc_hash,
    };

    const store = try a.create(Store);
    store.* = .{
        .io = std.testing.io,
        .allocator = a,
        .root = try a.dupe(u8, "/mirror-test-root"),
        .sk = sk,
        .signer = pk,
        .snapshot = snap,
        .snapshot_bytes = snap_bytes,
        .envelope = env,
        .envelope_bytes = env_bytes,
        .release = release,
        .release_digest = digest,
        .descriptors = descriptors,
        .discovery = discovery,
        .has_files_dir = false,
    };
    return store;
}

fn freeStore(a: Allocator, store: *Store) void {
    store.deinit(a);
    a.destroy(store);
}

test "mirror: snapshot wire round trip + signature" {
    const a = testing.allocator;
    const sk = try secp.generateSecretKey();
    const release = try mkRelease(a, sk);
    defer release.deinit(a);
    const digest = try manifest.digest(a, release);

    var snap = Snapshot{
        .version = MIRROR_VERSION,
        .published_at = 1765411200,
        .releases = try a.alloc(ReleaseRef, 1),
        .signer = try secp.publicKeyFromSecret(sk),
        .signature = undefined,
    };
    snap.releases[0] = .{
        .manifest_digest = digest,
        .repo_id = try a.dupe(u8, release.repo_id),
        .upstream_revision = try a.dupe(u8, release.upstream_revision),
    };
    defer snap.deinit(a);
    snap.signature = try signSnapshot(snap, a, sk);

    const wire = try canonicalSnapshotBytes(a, snap);
    defer a.free(wire);
    try testing.expectEqualStrings(SNAPSHOT_DOMAIN, wire[0..SNAPSHOT_DOMAIN.len]);

    const back = try decodeSnapshot(a, wire);
    defer back.deinit(a);
    try testing.expect(try verifySnapshot(back, a));
    try testing.expectEqual(snap.published_at, back.published_at);
    try testing.expectEqualStrings("staccs/e2e-fixture", back.releases[0].repo_id);
    try testing.expectEqualSlices(u8, &snap.signature, &back.signature);

    // Signing bytes differ from wire bytes (signature excluded, own domain).
    const signing = try snapshotSigningBytes(a, snap);
    defer a.free(signing);
    try testing.expectEqualStrings(SNAPSHOT_SIGN_DOMAIN, signing[0..SNAPSHOT_SIGN_DOMAIN.len]);
    try testing.expect(signing.len < wire.len);
}

test "mirror: snapshot rejects tampered and malformed records" {
    const a = testing.allocator;
    const sk = try secp.generateSecretKey();
    const release = try mkRelease(a, sk);
    defer release.deinit(a);
    const digest = try manifest.digest(a, release);
    var snap = Snapshot{
        .version = MIRROR_VERSION,
        .published_at = 1765411200,
        .releases = try a.alloc(ReleaseRef, 1),
        .signer = try secp.publicKeyFromSecret(sk),
        .signature = undefined,
    };
    snap.releases[0] = .{
        .manifest_digest = digest,
        .repo_id = try a.dupe(u8, release.repo_id),
        .upstream_revision = try a.dupe(u8, release.upstream_revision),
    };
    defer snap.deinit(a);
    snap.signature = try signSnapshot(snap, a, sk);

    // Wrong domain tag.
    const wire = try canonicalSnapshotBytes(a, snap);
    defer a.free(wire);
    var bad_tag = try a.dupe(u8, wire);
    bad_tag[5] = 'X';
    try testing.expectError(error.BadDomainTag, decodeSnapshot(a, bad_tag));
    a.free(bad_tag);

    // Flipped signature byte → decodes, fails verify.
    var bad_snap = snap;
    bad_snap.signature[10] ^= 0xff;
    const bad_wire = try canonicalSnapshotBytes(a, bad_snap);
    defer a.free(bad_wire);
    const bad_rec = try decodeSnapshot(a, bad_wire);
    defer bad_rec.deinit(a);
    try testing.expect(!try verifySnapshot(bad_rec, a));
}

test "mirror: envelope round trip + verifyEnvelope" {
    const a = testing.allocator;
    const sk = try secp.generateSecretKey();
    const release = try mkRelease(a, sk);
    defer release.deinit(a);
    const man_bytes = try manifest.canonicalBytes(a, release);
    defer a.free(man_bytes);
    const sig = try manifest.sign(release, a, sk);

    const wire = try encodeEnvelope(a, man_bytes, sig);
    defer a.free(wire);
    try testing.expectEqualStrings(ENVELOPE_DOMAIN, wire[0..ENVELOPE_DOMAIN.len]);

    const env = try decodeEnvelope(a, wire);
    defer env.deinit(a);
    try testing.expectEqualSlices(u8, man_bytes, env.manifest_bytes);
    try testing.expect(try verifyEnvelope(a, env));

    // Wrong signature → envelope decodes, verify fails.
    var bad = env;
    bad.signature[0] ^= 0xff;
    try testing.expect(!try verifyEnvelope(a, bad));

    // Malformed wire rejected.
    try testing.expectError(error.BadDomainTag, decodeEnvelope(a, "nope"));
}

test "mirror: route table serves snapshot, manifest, descriptors, discovery" {
    const a = testing.allocator;
    const store = try mkStore(a);
    defer freeStore(a, store);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const ra = arena.allocator();

    // Index.
    var resp = try route(store, "GET", "/", null, ra);
    try testing.expectEqual(http.Status.ok, resp.status);
    try testing.expect(std.mem.indexOf(u8, resp.body, "\"signer\":\"") != null);
    try testing.expect(std.mem.indexOf(u8, resp.body, "staccs/e2e-fixture") != null);
    try testing.expect(std.mem.indexOf(u8, resp.body, "fixture.torrent") != null);

    // Health.
    resp = try route(store, "GET", "/health", null, ra);
    try testing.expectEqual(http.Status.ok, resp.status);
    try testing.expectEqualStrings("{\"status\":\"ok\"}", resp.body);

    // Signed records served byte-exact.
    resp = try route(store, "GET", "/snapshot.btr", null, ra);
    try testing.expectEqualSlices(u8, store.snapshot_bytes, resp.body);
    resp = try route(store, "GET", "/manifest.btr", null, ra);
    try testing.expectEqualSlices(u8, store.envelope_bytes, resp.body);

    // manifest.json exposes the full release + digest.
    resp = try route(store, "GET", "/manifest.json", null, ra);
    try testing.expectEqual(http.Status.ok, resp.status);
    try testing.expect(std.mem.indexOf(u8, resp.body, "\"repo_id\":\"staccs/e2e-fixture\"") != null);
    try testing.expect(std.mem.indexOf(u8, resp.body, "\"digest_source\":\"mirror_observation\"") != null);

    // Descriptor listing + bytes.
    resp = try route(store, "GET", "/descriptors", null, ra);
    try testing.expectEqual(http.Status.ok, resp.status);
    resp = try route(store, "GET", "/descriptors/fixture.torrent", null, ra);
    try testing.expectEqual(http.Status.ok, resp.status);
    try testing.expectEqualStrings(TORRENT_CT, resp.content_type);
    try testing.expectEqualSlices(u8, store.descriptors[0].bytes, resp.body);
    resp = try route(store, "GET", "/descriptors/nope.torrent", null, ra);
    try testing.expectEqual(http.Status.not_found, resp.status);

    // Discovery: stored record served verbatim without a live onion...
    const disc_name = store.discovery[0].name;
    const path = try std.fmt.allocPrint(ra, "/discovery/{s}", .{disc_name});
    resp = try route(store, "GET", path, null, ra);
    try testing.expectEqual(http.Status.ok, resp.status);
    try testing.expectEqualSlices(u8, store.discovery[0].bytes, resp.body);

    // ...and overlaid with the mirror's own endpoint when one is fronting.
    const onion_ep = try std.fmt.allocPrint(ra, "{s}.onion", .{body56});
    resp = try route(store, "GET", path, onion_ep, ra);
    try testing.expectEqual(http.Status.ok, resp.status);
    try testing.expect(std.mem.indexOf(u8, resp.body, onion_ep) != null);
    const overlaid = try onion.decodeDiscovery(ra, resp.body);
    defer overlaid.deinit(ra);
    try testing.expectEqualSlices(u8, &store.discovery[0].hash, &overlaid.descriptor_hash);
    try testing.expectEqualStrings(onion_ep, overlaid.seed_onions[0]);

    // Bad hash in the discovery path → 400; unknown path → 404; POST → 405.
    resp = try route(store, "GET", "/discovery/deadbeef.btr", null, ra);
    try testing.expectEqual(http.Status.bad_request, resp.status);
    resp = try route(store, "GET", "/nope", null, ra);
    try testing.expectEqual(http.Status.not_found, resp.status);
    resp = try route(store, "POST", "/", null, ra);
    try testing.expectEqual(http.Status.method_not_allowed, resp.status);
}

test "mirror: initStore + loadStore disk round trip" {
    const a = testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);

    const sk = try secp.generateSecretKey();
    const release = try mkRelease(a, sk);
    defer release.deinit(a);
    const man_bytes = try manifest.canonicalBytes(a, release);
    defer a.free(man_bytes);

    // Real payload + real torrent descriptor (built by metainfo itself).
    const payload_path = try std.fs.path.join(a, &.{ dir_path, "fixture.bin" });
    defer a.free(payload_path);
    try writeFileBytes(io, payload_path, "mirror-fixture-payload");
    const cr = try metainfo.buildTorrent(io, a, payload_path, .{});
    defer a.free(cr.data);
    const tor_path = try std.fs.path.join(a, &.{ dir_path, "fixture.torrent" });
    defer a.free(tor_path);
    try writeFileBytes(io, tor_path, cr.data);

    // Discovery record bound to the descriptor's SHA-256.
    var desc_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cr.data, &desc_hash, .{});
    const ep = try std.fmt.allocPrint(a, "{s}.onion", .{body56});
    defer a.free(ep);
    var onions = [_][]const u8{ep};
    const disc_wire = try onion.encodeDiscovery(.{ .descriptor_hash = desc_hash, .seed_onions = &onions }, a);
    defer a.free(disc_wire);
    const disc_path = try std.fs.path.join(a, &.{ dir_path, "disc.btr" });
    defer a.free(disc_path);
    try writeFileBytes(io, disc_path, disc_wire);

    const man_path = try std.fs.path.join(a, &.{ dir_path, "manifest.in.btr" });
    defer a.free(man_path);
    try writeFileBytes(io, man_path, man_bytes);

    const root = try std.fs.path.join(a, &.{ dir_path, "store" });
    defer a.free(root);
    var desc_paths = [_][]const u8{tor_path};
    var disc_paths = [_][]const u8{disc_path};
    const res = try initStore(io, a, .{
        .root = root,
        .manifest_path = man_path,
        .sk = sk,
        .descriptor_paths = &desc_paths,
        .discovery_paths = &disc_paths,
    });
    defer res.deinit(a);
    try testing.expectEqualStrings("staccs/e2e-fixture", res.repo_id);
    try testing.expectEqual(@as(usize, 1), res.descriptor_count);
    try testing.expectEqual(@as(usize, 1), res.discovery_count);

    // The store loads back, signatures verify, records are byte-exact.
    const store = try loadStore(io, a, root);
    defer freeStore(a, store);
    try testing.expectEqualStrings("staccs/e2e-fixture", store.release.repo_id);
    try testing.expectEqualSlices(u8, &res.release_digest, &store.release_digest);
    try testing.expectEqual(@as(usize, 1), store.descriptors.len);
    try testing.expectEqualSlices(u8, cr.data, store.descriptors[0].bytes);
    try testing.expectEqual(@as(usize, 1), store.discovery.len);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const resp = try route(store, "GET", "/", null, arena.allocator());
    try testing.expectEqual(http.Status.ok, resp.status);
    try testing.expect(std.mem.indexOf(u8, resp.body, "staccs/e2e-fixture") != null);
    const resp2 = try route(store, "GET", "/descriptors/fixture.torrent", null, arena.allocator());
    try testing.expectEqualSlices(u8, cr.data, resp2.body);

    // Signer mismatch: a manifest signed by a DIFFERENT key is rejected and
    // writes nothing (signer binding is checked before any file is created).
    const other_sk = try secp.generateSecretKey();
    const root2 = try std.fs.path.join(a, &.{ dir_path, "store2" });
    defer a.free(root2);
    try testing.expectError(error.SignerMismatch, initStore(io, a, .{
        .root = root2,
        .manifest_path = man_path,
        .sk = other_sk,
    }));

    // Tampered snapshot signature → load fails closed (BadSignature).
    const snap_path = try std.fs.path.join(a, &.{ root, SNAPSHOT_FILE });
    defer a.free(snap_path);
    const snap_bytes = try readSmallFile(io, a, snap_path, 1024 * 1024);
    defer a.free(snap_bytes);
    var snap = try decodeSnapshot(a, snap_bytes);
    defer snap.deinit(a);
    snap.signature[0] ^= 0xff;
    const bad_wire = try canonicalSnapshotBytes(a, snap);
    defer a.free(bad_wire);
    try writeFileBytes(io, snap_path, bad_wire);
    try testing.expectError(error.BadSignature, loadStore(io, a, root));
}

test "mirror: publishManifest replaces the repo ref and re-signs" {
    const a = testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);

    const sk = try secp.generateSecretKey();
    const release = try mkRelease(a, sk);
    defer release.deinit(a);
    const man_bytes = try manifest.canonicalBytes(a, release);
    defer a.free(man_bytes);
    const man_path = try std.fs.path.join(a, &.{ dir_path, "manifest.in.btr" });
    defer a.free(man_path);
    try writeFileBytes(io, man_path, man_bytes);

    const root = try std.fs.path.join(a, &.{ dir_path, "store" });
    defer a.free(root);
    const init_res = try initStore(io, a, .{ .root = root, .manifest_path = man_path, .sk = sk });
    defer init_res.deinit(a);

    // Publish with the store's own key: manifest.btr replaced, snapshot ref
    // recorded, everything still verifies.
    var res = try publishManifest(io, a, root, man_path, sk);
    try testing.expectEqualStrings("staccs/e2e-fixture", res.repo_id);
    a.free(res.repo_id);
    a.free(res.upstream_revision);
    const store = try loadStore(io, a, root);
    defer freeStore(a, store);
    try testing.expectEqual(@as(usize, 1), store.snapshot.releases.len);
    try testing.expectEqualSlices(u8, &res.release_digest, &store.snapshot.releases[0].manifest_digest);
    try testing.expect(try verifySnapshot(store.snapshot, a));

    // Publish v2 (new revision): the repo's ref is REPLACED, not appended.
    var rel2 = try mkRelease(a, sk);
    defer rel2.deinit(a);
    a.free(rel2.upstream_revision);
    rel2.upstream_revision = try a.dupe(u8, "f" ** 40);
    const man2 = try manifest.canonicalBytes(a, rel2);
    defer a.free(man2);
    const man2_path = try std.fs.path.join(a, &.{ dir_path, "manifest.v2.btr" });
    defer a.free(man2_path);
    try writeFileBytes(io, man2_path, man2);
    res = try publishManifest(io, a, root, man2_path, sk);
    try testing.expectEqualStrings("f" ** 40, res.upstream_revision);
    a.free(res.repo_id);
    a.free(res.upstream_revision);
    const store2 = try loadStore(io, a, root);
    defer freeStore(a, store2);
    try testing.expectEqual(@as(usize, 1), store2.snapshot.releases.len);
    try testing.expectEqualSlices(u8, "f" ** 40, store2.snapshot.releases[0].upstream_revision);
    try testing.expect(try verifyEnvelope(a, store2.envelope));
    try testing.expectEqualSlices(u8, man2, store2.envelope.manifest_bytes);

    // Wrong signer on the manifest → SignerMismatch, nothing written.
    const other_sk = try secp.generateSecretKey();
    const other_release = try mkRelease(a, other_sk);
    defer other_release.deinit(a);
    const other_man = try manifest.canonicalBytes(a, other_release);
    defer a.free(other_man);
    const other_sig = try manifest.sign(other_release, a, other_sk);
    const other_env = try encodeEnvelope(a, other_man, other_sig);
    defer a.free(other_env);
    const other_path = try std.fs.path.join(a, &.{ dir_path, "manifest.other.btr" });
    defer a.free(other_path);
    try writeFileBytes(io, other_path, other_env);
    try testing.expectError(error.SignerMismatch, publishManifest(io, a, root, other_path, sk));

    // Right signer on the manifest, wrong key supplied → KeyMismatch.
    try testing.expectError(error.KeyMismatch, publishManifest(io, a, root, man_path, other_sk));

    // No store → SnapshotMissing.
    const empty_root = try std.fs.path.join(a, &.{ dir_path, "empty" });
    defer a.free(empty_root);
    try testing.expectError(error.SnapshotMissing, publishManifest(io, a, empty_root, man_path, sk));
}

test "mirror: http response head handling" {
    const a = testing.allocator;
    const resp = Response{
        .status = .ok,
        .content_type = OCTET_CT,
        .body = "hello-bytes",
    };
    const out = try headResponse(a, resp);
    defer a.free(out);
    // Headers only: no body bytes, but Content-Length describes the GET body.
    try testing.expect(std.mem.indexOf(u8, out, "Content-Length: 11\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, out, "\r\n\r\n"));
    try testing.expect(std.mem.indexOf(u8, out, "hello-bytes") == null);
}
