const std = @import("std");
const Allocator = std.mem.Allocator;
const secp = @import("secp.zig");
const bencode = @import("bencode.zig");
const manifest = @import("manifest.zig");
const mirror = @import("mirror.zig");
const anchor = @import("anchor.zig");
const trust = @import("trust.zig");
const hf_catalog = @import("hf_catalog.zig");

const log = std.log.scoped(.rungate);

/// The run gate (spec §3): resolve a TRUSTED manifest + anchor → check for
/// existing matching files in the content-addressed local store → fetch
/// missing verified pieces from mirror sources → validate full-file SHA-256
/// and length for every required file → atomically admit immutable objects →
/// hand the runner the exact objects to open.
///
/// Failure states are explicit and structured (never a bypass button):
///   BadEnvelope/BadSignature/BadManifest  manifest unresolvable or mis-signed
///   UntrustedSigner                       manifest/anchor signer not pinned
///   NotAdmissible                         anchor state != confirmed
///   NotRedistributable                    catalog/manifest says no new redistribution
///   NoCompleteSource                      no source served verifiable bytes
///   HashMismatch                          bytes disagree with the manifest (quarantine)
///   InsufficientDisk                      not enough free space for missing bytes
///   ProfileMismatch                       run profile not bound to this release
///   MissingRuntime                        named runner runtime absent (no silent proceed)
///   UnsupportedFormat                     manifest format version not supported
pub const Error = error{
    BadEnvelope,
    BadSignature,
    BadManifest,
    UntrustedSigner,
    NotAdmissible,
    NotRedistributable,
    NoCompleteSource,
    HashMismatch,
    InsufficientDisk,
    ProfileMismatch,
    MissingRuntime,
    UnsupportedFormat,
    HttpBadStatus,
    IoFailed,
};

pub const RunError = Error || mirror.EnvelopeError || anchor.Error ||
    manifest.ValidationError || manifest.RunProfileError ||
    bencode.EncodeError || bencode.DecodeError || secp.Error || error{OutOfMemory};

// ---------------------------------------------------------------------------
// Store layout (content-addressed, immutable admission)
// ---------------------------------------------------------------------------

pub const OBJECTS_DIR: []const u8 = "objects";
pub const ADMISSIONS_DIR: []const u8 = "admissions";
pub const QUARANTINE_DIR: []const u8 = "quarantine";

/// Canonical object path for a digest: <store>/objects/<64-hex>. The NAME is
/// the digest, so an object can never be mistaken for another file's bytes;
/// adoption still re-verifies length + SHA-256 unless --fast-adopt.
pub fn objectPath(store_dir: []const u8, digest_hex: [64]u8, allocator: Allocator) ![]u8 {
    return std.fs.path.join(allocator, &.{ store_dir, OBJECTS_DIR, &digest_hex });
}

pub fn admissionPath(store_dir: []const u8, digest_hex: [64]u8, allocator: Allocator) ![]u8 {
    return std.fs.path.join(allocator, &.{ store_dir, ADMISSIONS_DIR, &digest_hex });
}

fn quarantinePath(store_dir: []const u8, digest_hex: [64]u8, suffix: []const u8, allocator: Allocator) ![]u8 {
    return std.fmt.allocPrint(allocator, "{s}/{s}/{s}{s}", .{ store_dir, QUARANTINE_DIR, digest_hex[0..], suffix });
}

/// Create the store layout (idempotent).
pub fn ensureStoreDirs(io: std.Io, store_dir: []const u8, allocator: Allocator) !void {
    const cwd = std.Io.Dir.cwd();
    inline for (.{ OBJECTS_DIR, ADMISSIONS_DIR, QUARANTINE_DIR }) |sub| {
        const p = try std.fs.path.join(allocator, &.{ store_dir, sub });
        defer allocator.free(p);
        cwd.createDirPath(io, p) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return error.IoFailed,
        };
    }
}

// ---------------------------------------------------------------------------
// Admission records (bencode, sorted keys)
// ---------------------------------------------------------------------------

pub const Admission = struct {
    path: []const u8, // release-relative path (owned)
    byte_length: u64,
    sha256: [32]u8,
    manifest_digest: [32]u8,
    admitted_at: i64,
    source: []const u8, // "fetch" | "orphan-verified" (owned)

    pub fn deinit(self: Admission, allocator: Allocator) void {
        allocator.free(self.path);
        allocator.free(self.source);
    }
};

fn admissionEncode(allocator: Allocator, adm: Admission) ![]u8 {
    // Keys sorted: admitted_at, byte_length, manifest_digest, path, sha256, source
    const entries = [_]bencode.Value.DictEntry{
        .{ .key = "admitted_at", .value = .{ .integer = adm.admitted_at } },
        .{ .key = "byte_length", .value = .{ .integer = @intCast(adm.byte_length) } },
        .{ .key = "manifest_digest", .value = .{ .string = &adm.manifest_digest } },
        .{ .key = "path", .value = .{ .string = adm.path } },
        .{ .key = "sha256", .value = .{ .string = &adm.sha256 } },
        .{ .key = "source", .value = .{ .string = adm.source } },
    };
    return bencode.encode(allocator, .{ .dict = &entries });
}

fn admissionDecode(allocator: Allocator, bytes: []const u8) !Admission {
    var v = bencode.decode(allocator, bytes) catch return error.BadEnvelope;
    defer v.deinit(allocator);
    const dict = v.dict;
    var adm = Admission{
        .path = undefined,
        .byte_length = 0,
        .sha256 = undefined,
        .manifest_digest = undefined,
        .admitted_at = 0,
        .source = undefined,
    };
    var have: usize = 0;
    for (dict) |e| {
        if (std.mem.eql(u8, e.key, "admitted_at")) {
            adm.admitted_at = e.value.asInt() orelse return error.BadEnvelope;
            have += 1;
        } else if (std.mem.eql(u8, e.key, "byte_length")) {
            const n = e.value.asInt() orelse return error.BadEnvelope;
            if (n < 0) return error.BadEnvelope;
            adm.byte_length = @intCast(n);
            have += 1;
        } else if (std.mem.eql(u8, e.key, "manifest_digest")) {
            const s = e.value.asString() orelse return error.BadEnvelope;
            if (s.len != 32) return error.BadEnvelope;
            @memcpy(&adm.manifest_digest, s);
            have += 1;
        } else if (std.mem.eql(u8, e.key, "path")) {
            adm.path = try allocator.dupe(u8, e.value.asString() orelse return error.BadEnvelope);
            have += 1;
        } else if (std.mem.eql(u8, e.key, "sha256")) {
            const s = e.value.asString() orelse return error.BadEnvelope;
            if (s.len != 32) return error.BadEnvelope;
            @memcpy(&adm.sha256, s);
            have += 1;
        } else if (std.mem.eql(u8, e.key, "source")) {
            adm.source = try allocator.dupe(u8, e.value.asString() orelse return error.BadEnvelope);
            have += 1;
        }
    }
    if (have != 6) {
        adm.deinit(allocator);
        return error.BadEnvelope;
    }
    return adm;
}

// ---------------------------------------------------------------------------
// Hashing helpers (streaming SHA-256)
// ---------------------------------------------------------------------------

const HASH_CHUNK = 1024 * 1024;

/// SHA-256 of a file's exact bytes, streaming (memory-bounded for big models).
pub fn hashFile(io: std.Io, path: []const u8, allocator: Allocator, out: *[32]u8) !void {
    const cwd = std.Io.Dir.cwd();
    const st = cwd.statFile(io, path, .{}) catch return error.IoFailed;
    if (st.kind != .file) return error.IoFailed;
    const file = cwd.openFile(io, path, .{}) catch return error.IoFailed;
    defer file.close(io);
    var buf = try allocator.alloc(u8, HASH_CHUNK);
    defer allocator.free(buf);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var remaining = st.size;
    while (remaining > 0) {
        const chunk = buf[0..@min(buf.len, remaining)];
        const n = file.readStreaming(io, &.{chunk}) catch return error.IoFailed;
        if (n == 0) return error.IoFailed; // short read
        h.update(chunk[0..n]);
        remaining -= n;
    }
    h.final(out);
}

fn deleteFileBestEffort(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

// ---------------------------------------------------------------------------
// Fetch sources (mirror HTTP; injectable for tests)
// ---------------------------------------------------------------------------

pub const FetchFn = *const fn (
    ctx: *anyopaque,
    io: std.Io,
    allocator: Allocator,
    url: []const u8,
    out_path: []const u8,
) anyerror!void;

/// Built-in fetch: HTTP GET streaming the body straight to `out_path`
/// (no whole-file buffering — model files are gigabytes). Onion URLs are
/// reached through the node's Tor SOCKS setup exactly like the mirror's own
/// loopback surface; clearnet mirrors are direct.
pub fn httpFetch(
    ctx: *anyopaque,
    io: std.Io,
    allocator: Allocator,
    url: []const u8,
    out_path: []const u8,
) anyerror!void {
    _ = ctx;
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();

    const cwd = std.Io.Dir.cwd();
    const file = cwd.createFile(io, out_path, .{ .truncate = true }) catch return error.IoFailed;
    defer file.close(io);
    var buf: [64 * 1024]u8 = undefined;
    var fw = file.writer(io, &buf);
    const headers = [_]std.http.Header{
        .{ .name = "user-agent", .value = "carl-rungate/0.3" },
        .{ .name = "accept", .value = "application/octet-stream" },
    };
    const result = client.fetch(.{
        .location = .{ .url = url },
        .response_writer = &fw.interface,
        .extra_headers = &headers,
    }) catch return error.IoFailed;
    fw.interface.flush() catch return error.IoFailed;
    if (result.status != .ok) return error.HttpBadStatus;
}

/// Percent-encode a release-relative path for a URL path segment set.
/// Manifest paths are already safe (no traversal/control); this escapes
/// everything outside the unreserved set so the URL is unambiguous.
fn encodeUrlPath(allocator: Allocator, p: []const u8) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    for (p) |c| {
        const unreserved = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or c == '-' or c == '_' or c == '.' or c == '~' or c == '/';
        if (unreserved) {
            try out.append(allocator, c);
        } else {
            const hex = "0123456789ABCDEF";
            try out.append(allocator, '%');
            try out.append(allocator, hex[c >> 4]);
            try out.append(allocator, hex[c & 0xf]);
        }
    }
    return out.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// Trust gate
// ---------------------------------------------------------------------------

/// A signer is trusted when pinned by the active trust record AND not revoked.
pub fn signerTrusted(r: trust.TrustRecord, signer: secp.PublicKey) bool {
    for (r.revoked) |rk| {
        if (std.mem.eql(u8, &rk, &signer)) return false;
    }
    for (r.trust_keys) |tk| {
        if (std.mem.eql(u8, &tk.key, &signer)) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------

pub const Options = struct {
    io: std.Io,
    allocator: Allocator,
    now: i64,

    /// Manifest ENVELOPE bytes (what a mirror serves at /manifest.btr).
    envelope_bytes: []const u8,
    /// Active operator trust record (caller owns; loadActive or a test build).
    trust_record: *const trust.TrustRecord,
    /// Anchor record + leaf->anchor proof for the manifest's digest.
    anchor_record: *const anchor.Record,
    anchor_proof: *const anchor.Proof,
    /// Chain observation for inclusion classification.
    head_height: u64,
    block_at_record: ?[32]u8 = null,

    /// Content-addressed admission store (created if missing).
    store_dir: []const u8,
    /// Mirror origins serving /files/<path>; tried IN ORDER (retry another
    /// source on failure — spec: corrupt data retries, never bypasses).
    fetch_bases: []const []const u8 = &.{},

    /// Catalog snapshot for the availability gate. Null = not_checked: the
    /// manifest's own redistribution field then governs new fetches.
    hf_snapshot: ?*const hf_catalog.Snapshot = null,
    /// Run profile binding: when set, its release_digest MUST equal this
    /// manifest's digest and every required path must be present.
    profile: ?*const manifest.RunProfile = null,

    /// Skip re-hashing already-admitted objects (trust the admission record +
    /// content-addressed name). Default false: the gate re-verifies bytes.
    fast_adopt: bool = false,
    /// Free bytes on the store's filesystem, when known (spec: insufficient
    /// disk is an explicit failure state). Null = not probed → check skipped.
    disk_free_bytes: ?u64 = null,
    /// Runtime the runner will be opened from (spec §3 failure state
    /// "missing runtime"). When set it MUST exist as a regular file, else
    /// MissingRuntime — the gate never proceeds on a named-but-absent runtime.
    runner_path: ?[]const u8 = null,

    /// Injectable fetch (tests). Null → httpFetch.
    fetch_fn: ?FetchFn = null,
    fetch_ctx: *anyopaque = undefined,
};

pub const Outcome = enum { adopted, fetched };

pub const EntryReport = struct {
    /// Borrowed from report.release.
    path: []const u8,
    byte_length: u64,
    sha256_hex: [64]u8,
    outcome: Outcome,
    /// True when an existing admission was trusted without re-hashing.
    rehash_skipped: bool,
    /// The EXACT object the runner must open (owned).
    object_path: []u8,
};

pub const Report = struct {
    /// Owned; the resolved+validated release behind every decision.
    release: manifest.Release,
    manifest_digest: [32]u8,
    anchor_state: anchor.State,
    /// Availability verdict state string (owned) or "not_checked".
    availability_state: []u8,
    availability_detail: []u8,
    entries: []EntryReport,
    adopted_count: usize = 0,
    fetched_count: usize = 0,
    profile_runner: []u8, // owned; "" when no profile given

    pub fn deinit(self: Report, allocator: Allocator) void {
        self.release.deinit(allocator);
        allocator.free(self.availability_state);
        allocator.free(self.availability_detail);
        for (self.entries) |e| allocator.free(e.object_path);
        allocator.free(self.entries);
        allocator.free(self.profile_runner);
    }
};

/// Resolve + validate the trusted manifest: envelope decode, signature
/// verify, structural validate, and the trust gate on mirror_signer.
pub fn resolveTrustedManifest(
    allocator: Allocator,
    envelope_bytes: []const u8,
    trust_record: trust.TrustRecord,
) RunError!manifest.Release {
    var env = mirror.decodeEnvelope(allocator, envelope_bytes) catch return error.BadEnvelope;
    defer env.deinit(allocator);
    // Decode BEFORE the signature check: decode validates the manifest's
    // format version, and "unsupported format" is its own failure state —
    // a wrong-version manifest must not be misreported as a bad signature.
    var release = manifest.decode(allocator, env.manifest_bytes) catch |e| {
        if (e == error.UnsupportedVersion) return error.UnsupportedFormat;
        return error.BadManifest;
    };
    errdefer release.deinit(allocator);
    manifest.validate(allocator, release) catch |e| {
        if (e == error.UnsupportedVersion) return error.UnsupportedFormat;
        return error.BadManifest;
    };
    const sig_ok = mirror.verifyEnvelope(allocator, env) catch return error.BadSignature;
    if (!sig_ok) return error.BadSignature;
    if (!signerTrusted(trust_record, release.mirror_signer)) return error.UntrustedSigner;
    return release;
}

/// Classify anchor inclusion (reported by the CLI even on rejection).
pub fn classifyAnchor(
    allocator: Allocator,
    rec: anchor.Record,
    proof: anchor.Proof,
    head_height: u64,
    block_at_record: ?[32]u8,
    manifest_published_at: ?i64,
) RunError!anchor.State {
    const sig_ok = anchor.verifyRecordSignature(allocator, rec) catch false;
    return anchor.classify(.{
        .record = rec,
        .proof = proof,
        .observation = .{ .head_height = head_height, .block_at_record = block_at_record },
        .record_signature_valid = sig_ok,
        .manifest_published_at = manifest_published_at,
    });
}

fn loadAdmission(io: std.Io, allocator: Allocator, path: []const u8) ?Admission {
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024)) catch return null;
    defer allocator.free(bytes);
    return admissionDecode(allocator, bytes) catch null;
}

fn writeAdmission(io: std.Io, allocator: Allocator, store_dir: []const u8, digest_hex: [64]u8, adm: Admission) !void {
    const path = try admissionPath(store_dir, digest_hex, allocator);
    defer allocator.free(path);
    const bytes = try admissionEncode(allocator, adm);
    defer allocator.free(bytes);
    mirror.writeFileAtomic(io, path, bytes) catch return error.IoFailed;
}

fn quarantineObject(io: std.Io, allocator: Allocator, store_dir: []const u8, digest_hex: [64]u8) void {
    // Move a corrupt object + admission aside instead of deleting: the spec
    // wants quarantine OR discard, and quarantine keeps evidence.
    const cwd = std.Io.Dir.cwd();
    const obj = objectPath(store_dir, digest_hex, allocator) catch return;
    defer allocator.free(obj);
    const q = quarantinePath(store_dir, digest_hex, ".corrupt", allocator) catch return;
    defer allocator.free(q);
    std.Io.Dir.rename(cwd, obj, cwd, q, io) catch {
        deleteFileBestEffort(io, obj);
    };
    const adm = admissionPath(store_dir, digest_hex, allocator) catch return;
    defer allocator.free(adm);
    const qa = quarantinePath(store_dir, digest_hex, ".admission.corrupt", allocator) catch return;
    defer allocator.free(qa);
    std.Io.Dir.rename(cwd, adm, cwd, qa, io) catch {
        deleteFileBestEffort(io, adm);
    };
}

pub fn run(opts: Options) RunError!Report {
    const a = opts.allocator;
    const io = opts.io;
    const cwd = std.Io.Dir.cwd();

    // 0) Missing-runtime failure state (spec §3): a NAMED runtime must exist
    //    as a regular file before anything is fetched or admitted — the gate
    //    never proceeds on a named-but-absent runtime, and there is no bypass.
    if (opts.runner_path) |rp| {
        const rst = cwd.statFile(io, rp, .{}) catch return error.MissingRuntime;
        if (rst.kind != .file) return error.MissingRuntime;
    }

    // 1) Trusted manifest.
    var release = try resolveTrustedManifest(a, opts.envelope_bytes, opts.trust_record.*);
    errdefer release.deinit(a);
    const manifest_digest = try manifest.digest(a, release);

    // 2) Anchor inclusion: only `confirmed` is admissible.
    const anchor_state = try classifyAnchor(
        a,
        opts.anchor_record.*,
        opts.anchor_proof.*,
        opts.head_height,
        opts.block_at_record,
        release.published_at,
    );
    if (!anchor.admissible(anchor_state)) return error.NotAdmissible;

    // 3) Availability (catalog when present; manifest redistribution always
    //    governs NEW fetches — adopted bytes are never recalled).
    var availability_state: []u8 = try a.dupe(u8, "not_checked");
    var availability_detail: []u8 = try a.dupe(u8, "");
    var catalog_blocks_fetch = false;
    if (opts.hf_snapshot) |snap| {
        const v = hf_catalog.availability(snap.*, release.repo_id);
        a.free(availability_state);
        availability_state = try a.dupe(u8, v.state);
        a.free(availability_detail);
        availability_detail = try a.dupe(u8, v.detail);
        catalog_blocks_fetch = !v.redistributable;
    }
    const manifest_allows_fetch = release.redistribution == .allowed;

    // 4) Store layout.
    try ensureStoreDirs(io, opts.store_dir, a);

    // 5) Per-entry store check: adopt verified objects, collect missing.
    var entries = std.ArrayList(EntryReport).empty;
    errdefer {
        for (entries.items) |e| a.free(e.object_path);
        entries.deinit(a);
    }
    var missing = std.ArrayList(u32).empty;
    errdefer missing.deinit(a);
    var adopted_count: usize = 0;

    for (release.entries, 0..) |entry, idx| {
        var digest_hex: [64]u8 = undefined;
        secp.toHex(&entry.sha256, &digest_hex);
        const obj_path = try objectPath(opts.store_dir, digest_hex, a);
        const adm_path = try admissionPath(opts.store_dir, digest_hex, a);

        const obj_stat = cwd.statFile(io, obj_path, .{}) catch null;

        if (obj_stat) |st| {
            if (st.kind != .file or st.size != entry.byte_length) {
                // Name says digest D, bytes say otherwise → corrupt: quarantine.
                quarantineObject(io, a, opts.store_dir, digest_hex);
                a.free(obj_path);
                a.free(adm_path);
                return error.HashMismatch;
            }
            const admission = loadAdmission(io, a, adm_path);
            if (admission) |adm| {
                // Admission binds digest+length+path; verify it describes THIS entry.
                const binds = std.mem.eql(u8, &adm.sha256, &entry.sha256) and
                    adm.byte_length == entry.byte_length and
                    std.mem.eql(u8, adm.path, entry.path);
                if (!binds) {
                    var bad = adm;
                    bad.deinit(a);
                    quarantineObject(io, a, opts.store_dir, digest_hex);
                    a.free(obj_path);
                    a.free(adm_path);
                    return error.HashMismatch;
                }
                if (!opts.fast_adopt) {
                    var got: [32]u8 = undefined;
                    hashFile(io, obj_path, a, &got) catch {
                        a.free(obj_path);
                        a.free(adm_path);
                        var bad2 = adm;
                        bad2.deinit(a);
                        quarantineObject(io, a, opts.store_dir, digest_hex);
                        return error.HashMismatch;
                    };
                    if (!std.mem.eql(u8, &got, &entry.sha256)) {
                        quarantineObject(io, a, opts.store_dir, digest_hex);
                        a.free(obj_path);
                        a.free(adm_path);
                        var bad3 = adm;
                        bad3.deinit(a);
                        return error.HashMismatch;
                    }
                }
                var adm2 = adm;
                adm2.deinit(a);
                adopted_count += 1;
                try entries.append(a, .{
                    .path = entry.path,
                    .byte_length = entry.byte_length,
                    .sha256_hex = digest_hex,
                    .outcome = .adopted,
                    .rehash_skipped = opts.fast_adopt,
                    .object_path = obj_path,
                });
                continue;
            }
            // Orphan object (no admission record): untrusted bytes — verify by
            // hashing, then adopt with a fresh record (spec: adopt via verified
            // content-addressed storage, never a mutable path).
            var got: [32]u8 = undefined;
            hashFile(io, obj_path, a, &got) catch {
                quarantineObject(io, a, opts.store_dir, digest_hex);
                a.free(obj_path);
                a.free(adm_path);
                return error.HashMismatch;
            };
            if (!std.mem.eql(u8, &got, &entry.sha256)) {
                quarantineObject(io, a, opts.store_dir, digest_hex);
                a.free(obj_path);
                a.free(adm_path);
                return error.HashMismatch;
            }
            try writeAdmission(io, a, opts.store_dir, digest_hex, .{
                .path = entry.path,
                .byte_length = entry.byte_length,
                .sha256 = entry.sha256,
                .manifest_digest = manifest_digest,
                .admitted_at = opts.now,
                .source = "orphan-verified",
            });
            a.free(adm_path);
            adopted_count += 1;
            try entries.append(a, .{
                .path = entry.path,
                .byte_length = entry.byte_length,
                .sha256_hex = digest_hex,
                .outcome = .adopted,
                .rehash_skipped = false,
                .object_path = obj_path,
            });
            continue;
        }
        a.free(adm_path);
        try missing.append(a, @intCast(idx));
    }

    // 6) Disk check + redistribution gate before fetching anything.
    if (missing.items.len > 0) {
        var need: u64 = 0;
        for (missing.items) |i| need +|= release.entries[i].byte_length;
        if (opts.disk_free_bytes) |free| {
            if (free < need) return error.InsufficientDisk;
        }
        if (catalog_blocks_fetch or !manifest_allows_fetch) return error.NotRedistributable;
        if (opts.fetch_bases.len == 0) return error.NoCompleteSource;

        // 7) Fetch missing entries from mirror sources, in order.
        for (missing.items) |i| {
            const entry = release.entries[i];
            var admitted = false;
            for (opts.fetch_bases) |base| {
                const enc = try encodeUrlPath(a, entry.path);
                defer a.free(enc);
                const url = try std.fmt.allocPrint(a, "{s}/files/{s}", .{ base, enc });
                defer a.free(url);
                var tmp_name: [std.fs.max_path_bytes]u8 = undefined;
                const tmp = std.fmt.bufPrint(&tmp_name, "{s}/{s}.fetch.tmp", .{ opts.store_dir, OBJECTS_DIR }) catch return error.IoFailed;
                const fetch = opts.fetch_fn orelse httpFetch;
                fetch(opts.fetch_ctx, io, a, url, tmp) catch |err| {
                    log.warn("fetch {s} from {s} failed: {}", .{ entry.path, base, err });
                    deleteFileBestEffort(io, tmp);
                    continue;
                };
                // Verify FULL file: length + SHA-256 against the manifest.
                var got: [32]u8 = undefined;
                hashFile(io, tmp, a, &got) catch {
                    deleteFileBestEffort(io, tmp);
                    continue;
                };
                const tst = cwd.statFile(io, tmp, .{}) catch {
                    deleteFileBestEffort(io, tmp);
                    continue;
                };
                if (tst.size != entry.byte_length or !std.mem.eql(u8, &got, &entry.sha256)) {
                    // Corrupt/incomplete source bytes: discard, try another source.
                    log.warn("source {s} served unverified bytes for {s}", .{ base, entry.path });
                    deleteFileBestEffort(io, tmp);
                    continue;
                }
                // Verified: atomic admission under the digest name.
                var digest_hex: [64]u8 = undefined;
                secp.toHex(&entry.sha256, &digest_hex);
                const obj_path = try objectPath(opts.store_dir, digest_hex, a);
                std.Io.Dir.rename(cwd, tmp, cwd, obj_path, io) catch {
                    deleteFileBestEffort(io, tmp);
                    a.free(obj_path);
                    return error.IoFailed;
                };
                try writeAdmission(io, a, opts.store_dir, digest_hex, .{
                    .path = entry.path,
                    .byte_length = entry.byte_length,
                    .sha256 = entry.sha256,
                    .manifest_digest = manifest_digest,
                    .admitted_at = opts.now,
                    .source = "fetch",
                });
                try entries.append(a, .{
                    .path = entry.path,
                    .byte_length = entry.byte_length,
                    .sha256_hex = digest_hex,
                    .outcome = .fetched,
                    .rehash_skipped = false,
                    .object_path = obj_path,
                });
                admitted = true;
                break;
            }
            if (!admitted) return error.NoCompleteSource;
        }
    }

    // 8) Run-profile binding (the runner opens EXACTLY these objects).
    var profile_runner: []u8 = try a.dupe(u8, "");
    if (opts.profile) |p| {
        const sig_ok = manifest.verifyProfileSignature(p.*, a) catch false;
        if (!sig_ok or !std.mem.eql(u8, &p.release_digest, &manifest_digest)) {
            return error.ProfileMismatch;
        }
        for (p.required_paths) |rp| {
            var found = false;
            for (release.entries) |e| {
                if (std.mem.eql(u8, e.path, rp)) found = true;
            }
            if (!found) return error.ProfileMismatch;
        }
        profile_runner = try a.dupe(u8, p.runner_build_id);
    }

    return .{
        .release = release,
        .manifest_digest = manifest_digest,
        .anchor_state = anchor_state,
        .availability_state = availability_state,
        .availability_detail = availability_detail,
        .entries = try entries.toOwnedSlice(a),
        .adopted_count = adopted_count,
        .fetched_count = missing.items.len,
        .profile_runner = profile_runner,
    };
}

// ---------------------------------------------------------------------------
// HF cache adoption (zero-redownload reuse; spec S3 line 35)
// ---------------------------------------------------------------------------

/// Cache outcome for one manifest entry.
pub const CacheOutcome = enum {
    /// Cache file verified + admitted to content-addressed store.
    adopted,
    /// Object already existed in store; admission record bound.
    already,
    /// No cache file for this path (run-gate will fetch from mirror).
    missing,
    /// Cache file exists but length/SHA disagree with manifest (corrupt).
    corrupt,
};

pub const CacheEntryReport = struct {
    path: []const u8, // borrowed from release.entries
    byte_length: u64,
    sha256_hex: [64]u8,
    outcome: CacheOutcome,
    /// Owned; path to cache file or object (depends on outcome).
    detail_path: []u8,
};

pub const CacheReport = struct {
    release: manifest.Release,
    manifest_digest: [32]u8,
    entries: []CacheEntryReport,
    adopted_count: usize = 0,
    already_count: usize = 0,
    missing_count: usize = 0,
    corrupt_count: usize = 0,

    pub fn deinit(self: CacheReport, allocator: Allocator) void {
        self.release.deinit(allocator);
        for (self.entries) |e| allocator.free(e.detail_path);
        allocator.free(self.entries);
    }
};

pub const CacheAdoptOptions = struct {
    io: std.Io,
    allocator: Allocator,
    now: i64,
    /// Manifest ENVELOPE bytes (what a mirror serves at /manifest.btr).
    envelope_bytes: []const u8,
    /// Active operator trust record (caller owns; loadActive or a test build).
    trust_record: *const trust.TrustRecord,
    /// Content-addressed admission store (created if missing).
    store_dir: []const u8,
    /// HF cache root (e.g. ~/.cache/huggingface or a test fixture dir).
    cache_root: []const u8,
};

/// Build the HF cache repo directory name: "fixture/e2e-payload" →
/// "models--fixture--e2e-payload" (HF cache layout).
pub fn cacheRepoDirName(allocator: Allocator, repo_id: []const u8) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "models--");
    for (repo_id) |c| {
        if (c == '/') {
            try out.appendSlice(allocator, "--");
        } else {
            try out.append(allocator, c);
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Build the cache snapshot path: <cache_root>/<repo_dir>/snapshots/<rev>/<rel_path>.
pub fn cacheSnapshotPath(
    allocator: Allocator,
    cache_root: []const u8,
    repo_dir_name: []const u8,
    revision: []const u8,
    rel_path: []const u8,
) ![]u8 {
    const snap_base = try std.fs.path.join(allocator, &.{ cache_root, repo_dir_name, "snapshots", revision });
    defer allocator.free(snap_base);
    return std.fs.path.join(allocator, &.{ snap_base, rel_path });
}

/// Adopt existing verified HF cache bytes into the content-addressed store.
/// Zero-redownload: cache file length + SHA-256 checked against manifest,
/// then atomic copy to <store>/objects/<sha256> + admission record.
pub fn adoptFromCache(opts: CacheAdoptOptions) RunError!CacheReport {
    const a = opts.allocator;
    const io = opts.io;
    const cwd = std.Io.Dir.cwd();

    // 1) Trusted manifest (sig + pinned signer).
    var release = try resolveTrustedManifest(a, opts.envelope_bytes, opts.trust_record.*);
    errdefer release.deinit(a);
    const manifest_digest = try manifest.digest(a, release);

    // 2) Store layout.
    try ensureStoreDirs(io, opts.store_dir, a);

    // 3) Per-entry cache check + adopt.
    var entries = std.ArrayList(CacheEntryReport).empty;
    errdefer {
        for (entries.items) |e| a.free(e.detail_path);
        entries.deinit(a);
    }
    var adopted_count: usize = 0;
    var already_count: usize = 0;
    var missing_count: usize = 0;
    var corrupt_count: usize = 0;

    const repo_dir = try cacheRepoDirName(a, release.repo_id);
    defer a.free(repo_dir);

    for (release.entries) |entry| {
        var digest_hex: [64]u8 = undefined;
        secp.toHex(&entry.sha256, &digest_hex);
        const obj_path = try objectPath(opts.store_dir, digest_hex, a);
        const adm_path = try admissionPath(opts.store_dir, digest_hex, a);

        // Check if object already exists.
        const obj_stat = cwd.statFile(io, obj_path, .{}) catch null;
        if (obj_stat) |st| {
            if (st.kind != .file or st.size != entry.byte_length) {
                // Name says digest D, bytes say otherwise → corrupt: quarantine.
                quarantineObject(io, a, opts.store_dir, digest_hex);
                a.free(obj_path);
                a.free(adm_path);
                return error.HashMismatch;
            }
            const admission = loadAdmission(io, a, adm_path);
            if (admission) |adm| {
                // Admission binds digest+length+path; verify it describes THIS entry.
                const binds = std.mem.eql(u8, &adm.sha256, &entry.sha256) and
                    adm.byte_length == entry.byte_length and
                    std.mem.eql(u8, adm.path, entry.path);
                if (!binds) {
                    var bad = adm;
                    bad.deinit(a);
                    quarantineObject(io, a, opts.store_dir, digest_hex);
                    a.free(obj_path);
                    a.free(adm_path);
                    return error.HashMismatch;
                }
                // Strict default: re-verify the stored bytes even when the
                // admission record binds (an object can be corrupted in place).
                var obj_got: [32]u8 = undefined;
                hashFile(io, obj_path, a, &obj_got) catch {
                    var bad2 = adm;
                    bad2.deinit(a);
                    quarantineObject(io, a, opts.store_dir, digest_hex);
                    a.free(obj_path);
                    a.free(adm_path);
                    return error.HashMismatch;
                };
                if (!std.mem.eql(u8, &obj_got, &entry.sha256)) {
                    var bad3 = adm;
                    bad3.deinit(a);
                    quarantineObject(io, a, opts.store_dir, digest_hex);
                    a.free(obj_path);
                    a.free(adm_path);
                    return error.HashMismatch;
                }
                // Object verified + admission bound → already (no cache check needed).
                var adm2 = adm;
                adm2.deinit(a);
                already_count += 1;
                try entries.append(a, .{
                    .path = entry.path,
                    .byte_length = entry.byte_length,
                    .sha256_hex = digest_hex,
                    .outcome = .already,
                    .detail_path = obj_path,
                });
                continue;
            }
            // Orphan object (no admission record): untrusted bytes — verify by
            // hashing, then adopt with a fresh record.
            var got: [32]u8 = undefined;
            hashFile(io, obj_path, a, &got) catch {
                quarantineObject(io, a, opts.store_dir, digest_hex);
                a.free(obj_path);
                a.free(adm_path);
                return error.HashMismatch;
            };
            if (!std.mem.eql(u8, &got, &entry.sha256)) {
                quarantineObject(io, a, opts.store_dir, digest_hex);
                a.free(obj_path);
                a.free(adm_path);
                return error.HashMismatch;
            }
            try writeAdmission(io, a, opts.store_dir, digest_hex, .{
                .path = entry.path,
                .byte_length = entry.byte_length,
                .sha256 = entry.sha256,
                .manifest_digest = manifest_digest,
                .admitted_at = opts.now,
                .source = "orphan-verified",
            });
            a.free(adm_path);
            already_count += 1;
            try entries.append(a, .{
                .path = entry.path,
                .byte_length = entry.byte_length,
                .sha256_hex = digest_hex,
                .outcome = .already,
                .detail_path = obj_path,
            });
            continue;
        }
        a.free(adm_path);

        // Object missing: check cache.
        const cache_path = try cacheSnapshotPath(a, opts.cache_root, repo_dir, release.upstream_revision, entry.path);
        defer a.free(cache_path);
        const cache_stat = cwd.statFile(io, cache_path, .{}) catch null;
        if (cache_stat == null or cache_stat.?.kind != .file) {
            // No cache file → missing (run-gate will fetch from mirror).
            missing_count += 1;
            try entries.append(a, .{
                .path = entry.path,
                .byte_length = entry.byte_length,
                .sha256_hex = digest_hex,
                .outcome = .missing,
                .detail_path = try a.dupe(u8, cache_path),
            });
            continue;
        }

        // Cache file exists: verify length + SHA-256 before adopting.
        var got: [32]u8 = undefined;
        hashFile(io, cache_path, a, &got) catch {
            // Cache file unreadable → treat as corrupt.
            corrupt_count += 1;
            try entries.append(a, .{
                .path = entry.path,
                .byte_length = entry.byte_length,
                .sha256_hex = digest_hex,
                .outcome = .corrupt,
                .detail_path = try a.dupe(u8, cache_path),
            });
            continue;
        };
        const cst = cwd.statFile(io, cache_path, .{}) catch {
            corrupt_count += 1;
            try entries.append(a, .{
                .path = entry.path,
                .byte_length = entry.byte_length,
                .sha256_hex = digest_hex,
                .outcome = .corrupt,
                .detail_path = try a.dupe(u8, cache_path),
            });
            continue;
        };
        if (cst.size != entry.byte_length or !std.mem.eql(u8, &got, &entry.sha256)) {
            // Cache file corrupt (length or SHA mismatch).
            corrupt_count += 1;
            try entries.append(a, .{
                .path = entry.path,
                .byte_length = entry.byte_length,
                .sha256_hex = digest_hex,
                .outcome = .corrupt,
                .detail_path = try a.dupe(u8, cache_path),
            });
            continue;
        }

        // Cache verified: atomic copy to objects/<sha256> + admission record.
        var tmp_name: [std.fs.max_path_bytes]u8 = undefined;
        const tmp = std.fmt.bufPrint(&tmp_name, "{s}/{s}.adopt.tmp", .{ opts.store_dir, OBJECTS_DIR }) catch return error.IoFailed;
        std.Io.Dir.copyFile(cwd, cache_path, cwd, tmp, io, .{ .replace = true }) catch {
            deleteFileBestEffort(io, tmp);
            return error.IoFailed;
        };
        // Double-check tmp ( paranoia: copyFile could have been interrupted).
        var tmp_got: [32]u8 = undefined;
        hashFile(io, tmp, a, &tmp_got) catch {
            deleteFileBestEffort(io, tmp);
            return error.IoFailed;
        };
        const tst = cwd.statFile(io, tmp, .{}) catch {
            deleteFileBestEffort(io, tmp);
            return error.IoFailed;
        };
        if (tst.size != entry.byte_length or !std.mem.eql(u8, &tmp_got, &entry.sha256)) {
            deleteFileBestEffort(io, tmp);
            return error.IoFailed;
        }
        // Verified: atomic rename to object path + admission.
        std.Io.Dir.rename(cwd, tmp, cwd, obj_path, io) catch {
            deleteFileBestEffort(io, tmp);
            a.free(obj_path);
            return error.IoFailed;
        };
        try writeAdmission(io, a, opts.store_dir, digest_hex, .{
            .path = entry.path,
            .byte_length = entry.byte_length,
            .sha256 = entry.sha256,
            .manifest_digest = manifest_digest,
            .admitted_at = opts.now,
            .source = "hf-cache",
        });
        adopted_count += 1;
        try entries.append(a, .{
            .path = entry.path,
            .byte_length = entry.byte_length,
            .sha256_hex = digest_hex,
            .outcome = .adopted,
            .detail_path = obj_path,
        });
    }

    return .{
        .release = release,
        .manifest_digest = manifest_digest,
        .entries = try entries.toOwnedSlice(a),
        .adopted_count = adopted_count,
        .already_count = already_count,
        .missing_count = missing_count,
        .corrupt_count = corrupt_count,
    };
}

// ===========================================================================
// Tests
// ===========================================================================

const testing = std.testing;

fn sha256OneShot(b: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(b, &out, .{});
    return out;
}

const mirror_sk: secp.SecretKey = .{0xb3} ** 32;
const op_sk: secp.SecretKey = .{0x7b} ** 32;

/// Fetch stub: serves bytes whose suffix matches the URL; counts calls; can
/// be told to serve wrong bytes or fail entirely for one URL.
const StubCtx = struct {
    files: []const struct { suffix: []const u8, bytes: []const u8 },
    wrong_for: ?[]const u8 = null, // URL containing this → wrong bytes
    fail_for: ?[]const u8 = null, // URL containing this → transport error
    calls: usize = 0,
    last_url: []const u8 = "", // owned copy (gate frees its url buffer after fetch returns)

    fn setUrl(self: *StubCtx, allocator: Allocator, url: []const u8) !void {
        // Caller's allocator (arena in tests) — no free: arena reclaims.
        self.last_url = try allocator.dupe(u8, url);
    }
};

fn stubFetch(
    ctx: *anyopaque,
    io: std.Io,
    allocator: Allocator,
    url: []const u8,
    out_path: []const u8,
) anyerror!void {
    const c: *StubCtx = @ptrCast(@alignCast(ctx));
    c.calls += 1;
    try c.setUrl(allocator, url);
    if (c.fail_for != null and std.mem.indexOf(u8, url, c.fail_for.?) != null) return error.NetDown;
    var bytes: []const u8 = "WRONG";
    for (c.files) |f2| {
        if (std.mem.indexOf(u8, url, f2.suffix) != null) bytes = f2.bytes;
    }
    if (c.wrong_for != null and std.mem.indexOf(u8, url, c.wrong_for.?) != null) bytes = "WRONG";
    const file = try std.Io.Dir.cwd().createFile(io, out_path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, bytes);
}

const Fixture = struct {
    envelope: []u8,
    trust_rec: trust.TrustRecord,
    rec: anchor.Record,
    proof: anchor.Proof,
    digest: [32]u8,
    release: manifest.Release, // borrowed view for assertions only
    file_a: []const u8,
    file_b: []const u8,
};

fn buildFixture(a: Allocator) !Fixture {
    return buildFixtureVersioned(a, 1);
}

fn buildFixtureVersioned(a: Allocator, version: u32) !Fixture {
    const mirror_pk = try secp.publicKeyFromSecret(mirror_sk);
    const op_pk = try secp.publicKeyFromSecret(op_sk);

    const file_a = "hello carl gate - payload A\n";
    const file_b = "payload B, shorter\n";

    const entries = try a.alloc(manifest.Entry, 2);
    entries[0] = .{
        .path = "model.bin",
        .byte_length = file_a.len,
        .sha256 = sha256OneShot(file_a),
        .torrent_descriptor_hash = sha256OneShot("desc:model.bin"),
        .digest_source = .mirror_observation,
    };
    entries[1] = .{
        .path = "notes.txt",
        .byte_length = file_b.len,
        .sha256 = sha256OneShot(file_b),
        .torrent_descriptor_hash = sha256OneShot("desc:notes.txt"),
        .digest_source = .mirror_observation,
    };
    const release = manifest.Release{
        .version = version,
        .repo_id = "test/repo",
        .upstream_revision = "abcdef0123456789abcdef0123456789abcdef01",
        .provider = "carl-test",
        .license = "MIT",
        .published_at = 1000,
        .redistribution = .allowed,
        .mirror_signer = mirror_pk,
        .entries = entries,
    };

    const manifest_bytes = try manifest.canonicalBytes(a, release);
    defer a.free(manifest_bytes);
    const sig = try manifest.sign(release, a, mirror_sk);
    const envelope = try mirror.encodeEnvelope(a, manifest_bytes, sig);

    const digest = try manifest.digest(a, release);

    // Trust record pinning the mirror key, signed by the operator key.
    const tk = try a.alloc(trust.TrustKey, 1);
    tk[0] = .{ .key = mirror_pk, .added_at = 900 };
    const rk = try a.alloc(secp.PublicKey, 0);
    var trust_rec = trust.TrustRecord{
        .version = 1,
        .key_epoch = 1,
        .published_at = 900,
        .expires_at = 4102444800, // 2100
        .signer = op_pk,
        .trust_keys = tk,
        .revoked = rk,
        .signature = undefined,
    };
    trust_rec.signature = try trust.sign(trust_rec, a, op_sk);

    // Anchor record + inclusion proof for the manifest digest.
    const digests = [_][32]u8{digest};
    var batch = try anchor.buildBatch(a, &digests);
    defer batch.deinit(a);
    const proof = try anchor.proofAt(a, batch, 0);
    var rec = anchor.Record{
        .network = try a.dupe(u8, "regtest"), // owned: Record.deinit frees it
        .block_ref = 100,
        .block_id = sha256OneShot("block-100"),
        .anchored_at = 1100,
        .required_depth = 6,
        .batch_root = batch.root,
        .leaf_count = 1,
        .signer = op_pk,
        .signature = undefined,
    };
    try anchor.signRecord(a, &rec, op_sk);

    return .{
        .envelope = envelope,
        .trust_rec = trust_rec,
        .rec = rec,
        .proof = proof,
        .digest = digest,
        .release = release,
        .file_a = file_a,
        .file_b = file_b,
    };
}

const FixtureExtra = struct {
    fetch_fn: ?FetchFn = null,
    fetch_ctx: *anyopaque = undefined,
    fetch_bases: []const []const u8 = &.{},
    hf_snapshot: ?*const hf_catalog.Snapshot = null,
    profile: ?*const manifest.RunProfile = null,
    fast_adopt: bool = false,
    disk_free_bytes: ?u64 = null,
};

fn fixtureOptions(
    a: Allocator,
    io: std.Io,
    f: *const Fixture,
    store: []const u8,
    extra: FixtureExtra,
) Options {
    var o = Options{
        .io = io,
        .allocator = a,
        .now = 2000,
        .envelope_bytes = f.envelope,
        .trust_record = &f.trust_rec,
        .anchor_record = &f.rec,
        .anchor_proof = &f.proof,
        .head_height = 106, // depth 6 → confirmed
        .store_dir = store,
        .fetch_bases = &.{"http://mirror.test"},
    };
    if (extra.fetch_fn) |ff| {
        o.fetch_fn = ff;
        o.fetch_ctx = extra.fetch_ctx;
    }
    if (extra.fetch_bases.len != 0) o.fetch_bases = extra.fetch_bases;
    o.hf_snapshot = extra.hf_snapshot;
    o.profile = extra.profile;
    o.fast_adopt = extra.fast_adopt;
    o.disk_free_bytes = extra.disk_free_bytes;
    return o;
}

fn writeFileBytes(io: std.Io, path: []const u8, bytes: []const u8) !void {
    const file = try std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, bytes);
}

fn freeFixture(a: Allocator, f: *Fixture) void {
    a.free(f.envelope);
    f.trust_rec.deinit(a);
    f.rec.deinit(a);
    f.proof.deinit(a);
    // NOTE: f.release is a borrowed view over STATIC string literals
    // (paths, repo id, revision). std.mem.Allocator.free memsets the buffer
    // before rawFree (poison), so freeing literals through any allocator
    // writes to read-only .rodata → segfault. The arena reclaims the
    // arena-allocated parts via arena.deinit(); nothing here is freed.
}

test "gate: fetch missing, verify, admit, report exact objects" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var f = try buildFixture(a);
    defer freeFixture(a, &f);

    const lit_page = @intFromPtr(f.release.upstream_revision.ptr) & ~(@as(usize, std.heap.page_size_min) - 1);
    _ = std.os.linux.mprotect(@ptrFromInt(lit_page), std.heap.page_size_min, .{ .READ = true });

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };
    const opts = fixtureOptions(a, testing.io, &f, store, .{
        .fetch_fn = stubFetch,
        .fetch_ctx = &stub,
    });

    var rep = try run(opts);
    defer rep.deinit(a);

    try testing.expectEqual(@as(usize, 0), rep.adopted_count);
    try testing.expectEqual(@as(usize, 2), rep.fetched_count);
    try testing.expectEqual(@as(usize, 2), stub.calls);
    try testing.expectEqual(anchor.State.confirmed, rep.anchor_state);
    try testing.expectEqualStrings("not_checked", rep.availability_state);
    try testing.expectEqualStrings("http://mirror.test/files/notes.txt", stub.last_url);
    for (rep.entries) |e| {
        try testing.expectEqual(Outcome.fetched, e.outcome);
        // The object exists at the reported path with the manifest's bytes.
        var got: [32]u8 = undefined;
        try hashFile(testing.io, e.object_path, a, &got);
        const want = if (std.mem.eql(u8, e.path, "model.bin")) sha256OneShot(f.file_a) else sha256OneShot(f.file_b);
        try testing.expectEqualSlices(u8, &want, &got);
        // Admission record exists and binds the manifest digest.
        var hex: [64]u8 = undefined;
        secp.toHex(&want, &hex);
        const adm_path = try admissionPath(store, hex, a);
        defer a.free(adm_path);
        const adm = loadAdmission(testing.io, a, adm_path) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, &f.digest, &adm.manifest_digest);
        try testing.expectEqualStrings("fetch", adm.source);
        var adm2 = adm;
        adm2.deinit(a);
    }
}

test "gate: second run adopts without fetching (rehash on)" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };
    const opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    var rep1 = try run(opts);
    rep1.deinit(a);
    const calls_after_first = stub.calls;

    var rep2 = try run(opts);
    defer rep2.deinit(a);
    try testing.expectEqual(calls_after_first, stub.calls); // no new fetches
    try testing.expectEqual(@as(usize, 2), rep2.adopted_count);
    try testing.expectEqual(@as(usize, 0), rep2.fetched_count);
    for (rep2.entries) |e| try testing.expectEqual(Outcome.adopted, e.outcome);
}

test "gate: fast-adopt skips rehash; default rehash quarantines corrupt object" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };
    const opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    var rep1 = try run(opts);
    rep1.deinit(a);

    // Corrupt the model.bin object bytes in place (admission record stays).
    // Keep the SAME length: the gate's length precheck runs before fast_adopt,
    // so a length-changing corruption would fail both modes identically and
    // the fast-adopt path would never be exercised.
    var hex: [64]u8 = undefined;
    secp.toHex(&sha256OneShot(f.file_a), &hex);
    const obj = try objectPath(store, hex, a);
    defer a.free(obj);
    const corrupt = try a.alloc(u8, f.file_a.len);
    @memcpy(corrupt[0..14], "CORRUPTED-BYTE");
    @memset(corrupt[14..], 'x');
    try writeFileBytes(testing.io, obj, corrupt);

    // fast-adopt: trusts admission + name → adopts without rehashing.
    var opts_fast = opts;
    opts_fast.fast_adopt = true;
    var rep_fast = try run(opts_fast);
    defer rep_fast.deinit(a);
    try testing.expectEqual(@as(usize, 2), rep_fast.adopted_count);
    for (rep_fast.entries) |e| {
        if (std.mem.eql(u8, e.path, "model.bin")) try testing.expect(e.rehash_skipped);
    }

    // Default (rehash on): corrupt object → HashMismatch + quarantine evidence.
    if (run(opts)) |*bad| {
        bad.deinit(a);
        return error.TestExpectedError;
    } else |_| {}
    const q = try quarantinePath(store, hex, ".corrupt", a);
    defer a.free(q);
    const qs = std.Io.Dir.cwd().statFile(testing.io, q, .{}) catch null;
    try testing.expect(qs != null);
}

test "gate: orphan object adopted after verification" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    // Place a VALID object for model.bin WITHOUT an admission record.
    const objs_dir = try std.fs.path.join(a, &.{ store, "objects" });
    try std.Io.Dir.cwd().createDirPath(testing.io, objs_dir);
    var hex: [64]u8 = undefined;
    secp.toHex(&sha256OneShot(f.file_a), &hex);
    const obj = try objectPath(store, hex, a);
    defer a.free(obj);
    try writeFileBytes(testing.io, obj, f.file_a);

    var stub = StubCtx{ .files = &.{.{ .suffix = "notes.txt", .bytes = f.file_b }} };
    const opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    var rep = try run(opts);
    defer rep.deinit(a);
    try testing.expectEqual(@as(usize, 1), rep.adopted_count); // orphan adopted
    try testing.expectEqual(@as(usize, 1), rep.fetched_count); // notes.txt fetched
    // Admission record now exists for the orphan.
    const adm_path = try admissionPath(store, hex, a);
    defer a.free(adm_path);
    const adm = loadAdmission(testing.io, a, adm_path) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("orphan-verified", adm.source);
    var adm2 = adm;
    adm2.deinit(a);
}

test "gate: no source / all sources fail → NoCompleteSource" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    // No bases at all.
    const opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_bases = &.{} });
    if (run(opts)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.NoCompleteSource);

    // Bases present but every fetch fails.
    var stub = StubCtx{ .files = &.{}, .fail_for = "mirror.test" };
    const opts2 = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    if (run(opts2)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.NoCompleteSource);
}

test "gate: corrupt source bytes are discarded, next source used" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    // Base 1 serves WRONG bytes for model.bin; base 2 serves correct bytes.
    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    }, .wrong_for = "bad.test" };
    const opts = fixtureOptions(a, testing.io, &f, store, .{
        .fetch_fn = stubFetch,
        .fetch_ctx = &stub,
        .fetch_bases = &.{ "http://bad.test", "http://good.test" },
    });
    var rep = try run(opts);
    defer rep.deinit(a);
    try testing.expectEqual(@as(usize, 2), rep.fetched_count);
    // Every admitted object verifies against the manifest (per-entry content).
    for (rep.entries) |e| {
        var got: [32]u8 = undefined;
        try hashFile(testing.io, e.object_path, a, &got);
        const want = if (std.mem.eql(u8, e.path, "model.bin")) sha256OneShot(f.file_a) else sha256OneShot(f.file_b);
        try testing.expectEqualSlices(u8, &want, &got);
    }
}

test "gate: untrusted / revoked signer → UntrustedSigner" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    // Trust record that does NOT pin the mirror key.
    const other_pk = try secp.publicKeyFromSecret(.{0x33} ** 32);
    var no_pin = f.trust_rec;
    const tk2 = try a.alloc(trust.TrustKey, 1);
    tk2[0] = .{ .key = other_pk, .added_at = 900 };
    no_pin.trust_keys = tk2;
    no_pin.signature = try trust.sign(no_pin, a, op_sk);
    var opts = fixtureOptions(a, testing.io, &f, store, .{});
    opts.trust_record = &no_pin;
    if (run(opts)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.UntrustedSigner);

    // Mirror key pinned but REVOKED.
    var rev = f.trust_rec;
    rev.revoked = try a.alloc(secp.PublicKey, 1);
    rev.revoked[0] = f.release.mirror_signer;
    rev.signature = try trust.sign(rev, a, op_sk);
    var opts2 = fixtureOptions(a, testing.io, &f, store, .{});
    opts2.trust_record = &rev;
    if (run(opts2)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.UntrustedSigner);
}

test "gate: anchor pending → NotAdmissible" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    var opts = fixtureOptions(a, testing.io, &f, store, .{});
    opts.head_height = 103; // depth 3 < required 6 → pending
    if (run(opts)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.NotAdmissible);
}

test "gate: redistribution gated blocks fetch, adoption still allowed" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    // Rebuild the fixture with redistribution = gated.
    var gated = f.release;
    gated.redistribution = .gated;
    const gated_bytes = try manifest.canonicalBytes(a, gated);
    defer a.free(gated_bytes);
    const gated_sig = try manifest.sign(gated, a, mirror_sk);
    const gated_env = try mirror.encodeEnvelope(a, gated_bytes, gated_sig);
    defer a.free(gated_env);

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };
    var opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    opts.envelope_bytes = gated_env;

    // Nothing stored yet → fetch needed → blocked.
    if (run(opts)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.NotRedistributable);
    try testing.expectEqual(@as(usize, 0), stub.calls);

    // Adopt everything first under `allowed`, then flip to gated: adoption
    // of already-verified bytes is NOT new redistribution → passes.
    const opts_allowed = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    var rep1 = try run(opts_allowed);
    rep1.deinit(a);
    var rep2 = try run(opts); // gated envelope, store fully adopted
    defer rep2.deinit(a);
    try testing.expectEqual(@as(usize, 2), rep2.adopted_count);
}

test "gate: catalog snapshot gates fetches (available/unknown/not_covered)" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);

    const mk_snap = struct {
        // NOTE: `repos` must point at caller-owned storage. An anonymous
        // literal `&.{.{...}}` with runtime members is a stack temporary of
        // THIS frame — returning it dangles (garbage repo_id → wrong
        // availability verdicts). The caller passes the buffer.
        fn build(repos_buf: *[1]hf_catalog.RepoEntry, status: []const u8, license: []const u8) hf_catalog.Snapshot {
            repos_buf[0] = .{
                .repo_id = "test/repo",
                .revision = "abcdef0123456789abcdef0123456789abcdef01",
                .status = status,
                .license = license,
                .card_present = false,
                .card_data_sha256 = .{0} ** 32,
                .gated = false,
                .private = false,
                .files = &.{},
                .total_bytes = 0,
            };
            return .{
                .snapshot_time = 1500,
                .complete = true,
                .note = "",
                .requested_repos = &.{"test/repo"},
                .imported = 1,
                .repos = repos_buf[0..1],
                .missing = &.{},
                .unknown = &.{},
            };
        }
    };

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };

    // available + licensed → fetch allowed.
    var tmp1 = testing.tmpDir(.{});
    defer tmp1.cleanup();
    const store1 = try tmp1.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store1);
    var repos_ok: [1]hf_catalog.RepoEntry = undefined;
    const snap_ok = mk_snap.build(&repos_ok, "public", "MIT");
    const opts = fixtureOptions(a, testing.io, &f, store1, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub, .hf_snapshot = &snap_ok });
    var rep = try run(opts);
    // ASSERT BEFORE deinit: rep owns availability_state/detail strings.
    try testing.expectEqualStrings(hf_catalog.AVAIL_AVAILABLE, rep.availability_state);
    rep.deinit(a);

    // public but license unknown → blocked for fetches.
    var tmp2 = testing.tmpDir(.{});
    defer tmp2.cleanup();
    const store2 = try tmp2.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store2);
    var repos_unk: [1]hf_catalog.RepoEntry = undefined;
    const snap_unk = mk_snap.build(&repos_unk, "public", "");
    const opts2 = fixtureOptions(a, testing.io, &f, store2, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub, .hf_snapshot = &snap_unk });
    if (run(opts2)) |*r2| {
        r2.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.NotRedistributable);

    // repo not in catalog → not_covered → blocked for fetches.
    var tmp3 = testing.tmpDir(.{});
    defer tmp3.cleanup();
    const store3 = try tmp3.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store3);
    const empty_snap = hf_catalog.Snapshot{
        .snapshot_time = 1500,
        .complete = true,
        .note = "",
        .requested_repos = &.{},
        .imported = 0,
        .repos = &.{},
        .missing = &.{},
        .unknown = &.{},
    };
    const opts3 = fixtureOptions(a, testing.io, &f, store3, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub, .hf_snapshot = &empty_snap });
    if (run(opts3)) |*r3| {
        r3.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.NotRedistributable);
}

test "gate: insufficient disk blocks before fetching" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };
    var opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    opts.disk_free_bytes = 4; // less than the total missing bytes
    if (run(opts)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.InsufficientDisk);
    try testing.expectEqual(@as(usize, 0), stub.calls);
}

test "gate: named-but-absent runtime -> MissingRuntime before any work" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };
    var opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    opts.runner_path = try std.fs.path.join(a, &.{ store, "definitely-not-a-runner" });
    if (run(opts)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.MissingRuntime);
    // Fails closed BEFORE fetching: no source was ever dialed.
    try testing.expectEqual(@as(usize, 0), stub.calls);
}

test "gate: present runtime path passes the runtime gate" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);
    // A real regular file stands in for the runner runtime.
    const rf = try tmp.dir.createFile(testing.io, "runner", .{});
    rf.close(testing.io);
    const runner_path = try tmp.dir.realPathFileAlloc(testing.io, "runner", testing.allocator);
    defer testing.allocator.free(runner_path);

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };
    var opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    opts.runner_path = runner_path;
    var rep = try run(opts);
    defer rep.deinit(a);
    try testing.expectEqual(@as(usize, 2), rep.entries.len);
}

test "gate: unsupported manifest format version -> UnsupportedFormat" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);
    // Well-formed, well-signed envelope — but the manifest declares version 99.
    var f = try buildFixtureVersioned(a, 99);
    defer freeFixture(a, &f);
    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
    } };
    const opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub });
    if (run(opts)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.UnsupportedFormat);
    try testing.expectEqual(@as(usize, 0), stub.calls);
}

test "gate: run profile must bind the release digest" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    const op_pk = try secp.publicKeyFromSecret(op_sk);
    var prof = manifest.RunProfile{
        .version = manifest.RUN_PROFILE_VERSION,
        .release_digest = f.digest,
        .required_paths = &.{"model.bin"},
        .runner_build_id = "runner-test-1",
        .tokenizer = "tokenizer.json",
        .template = "chatml",
        .quant = "Q4_K_M",
        .context_limit = 4096,
        .test_evidence = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        .signer = op_pk,
        .signature = undefined,
    };
    prof.signature = try manifest.signProfile(prof, a, op_sk);

    var stub = StubCtx{ .files = &.{
        .{ .suffix = "model.bin", .bytes = f.file_a },
        .{ .suffix = "notes.txt", .bytes = f.file_b },
    } };
    const opts = fixtureOptions(a, testing.io, &f, store, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub, .profile = &prof });
    var rep = try run(opts);
    defer rep.deinit(a);
    try testing.expectEqualStrings("runner-test-1", rep.profile_runner);

    // Wrong bound digest → mismatch.
    var bad = prof;
    bad.release_digest = sha256OneShot("other");
    bad.signature = try manifest.signProfile(bad, a, op_sk);
    var tmp2 = testing.tmpDir(.{});
    defer tmp2.cleanup();
    const store2 = try tmp2.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store2);
    const opts2 = fixtureOptions(a, testing.io, &f, store2, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub, .profile = &bad });
    if (run(opts2)) |*r2| {
        r2.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.ProfileMismatch);

    // Unsigned profile → mismatch.
    var unsig = prof;
    unsig.signature = .{0} ** 64;
    var tmp3 = testing.tmpDir(.{});
    defer tmp3.cleanup();
    const store3 = try tmp3.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store3);
    const opts3 = fixtureOptions(a, testing.io, &f, store3, .{ .fetch_fn = stubFetch, .fetch_ctx = &stub, .profile = &unsig });
    if (run(opts3)) |*r3| {
        r3.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.ProfileMismatch);
}

test "gate: url path encoding escapes unsafe bytes" {
    const s1 = try encodeUrlPath(testing.allocator, "a/b-c_d.txt");
    defer testing.allocator.free(s1);
    try testing.expectEqualStrings("a/b-c_d.txt", s1);
    const s2 = try encodeUrlPath(testing.allocator, "my model.bin");
    defer testing.allocator.free(s2);
    try testing.expectEqualStrings("my%20model.bin", s2);
    const s = try encodeUrlPath(testing.allocator, "x\x01y");
    defer testing.allocator.free(s);
    try testing.expectEqualStrings("x%01y", s);
}

fn carl_rungate_opts(a: Allocator, f: *const Fixture, store: []const u8, cache: []const u8) CacheAdoptOptions {
    return .{
        .io = testing.io,
        .allocator = a,
        .now = 2000,
        .envelope_bytes = f.envelope,
        .trust_record = &f.trust_rec,
        .store_dir = store,
        .cache_root = cache,
    };
}

test "hf-adopt: cacheRepoDirName maps repo id to HF cache layout" {
    const a = testing.allocator;
    const d1 = try cacheRepoDirName(a, "test/repo");
    defer a.free(d1);
    try testing.expectEqualStrings("models--test--repo", d1);
    const d2 = try cacheRepoDirName(a, "org/model-name");
    defer a.free(d2);
    try testing.expectEqualStrings("models--org--model-name", d2);
}

test "hf-adopt: verified cache bytes adopted; rerun says already; corrupt cache rejected" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);
    const cache = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(cache);

    // HF cache layout: <cache>/models--test--repo/snapshots/<rev>/<path>
    const rev = f.release.upstream_revision;
    const snap_dir = try std.fs.path.join(a, &.{ cache, "models--test--repo", "snapshots", rev });
    try std.Io.Dir.cwd().createDirPath(testing.io, snap_dir);
    const cache_a = try std.fs.path.join(a, &.{ snap_dir, "model.bin" });
    const cache_b = try std.fs.path.join(a, &.{ snap_dir, "notes.txt" });
    try writeFileBytes(testing.io, cache_a, f.file_a);
    try writeFileBytes(testing.io, cache_b, f.file_b);

    const opts = carl_rungate_opts(a, &f, store, cache);
    var rep = try adoptFromCache(opts);
    defer rep.deinit(a);
    try testing.expectEqual(@as(usize, 2), rep.adopted_count);
    try testing.expectEqual(@as(usize, 0), rep.already_count);
    try testing.expectEqual(@as(usize, 0), rep.missing_count);
    try testing.expectEqual(@as(usize, 0), rep.corrupt_count);

    // Objects landed content-addressed with hf-cache admissions.
    for (rep.entries) |e| {
        try testing.expectEqual(CacheOutcome.adopted, e.outcome);
        var got: [32]u8 = undefined;
        try hashFile(testing.io, e.detail_path, a, &got);
        const want_entry = if (std.mem.eql(u8, e.path, "model.bin"))
            sha256OneShot(f.file_a)
        else
            sha256OneShot(f.file_b);
        try testing.expectEqualSlices(u8, &want_entry, &got);
        var hex: [64]u8 = undefined;
        secp.toHex(&want_entry, &hex);
        const adm_path = try admissionPath(store, hex, a);
        defer a.free(adm_path);
        const adm = loadAdmission(testing.io, a, adm_path) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("hf-cache", adm.source);
        try testing.expectEqualSlices(u8, &f.digest, &adm.manifest_digest);
        var adm2 = adm;
        adm2.deinit(a);
    }

    // Rerun: objects exist + admissions bound → already (idempotent, no re-copy).
    var rep2 = try adoptFromCache(opts);
    defer rep2.deinit(a);
    try testing.expectEqual(@as(usize, 0), rep2.adopted_count);
    try testing.expectEqual(@as(usize, 2), rep2.already_count);

    // Zero-redownload: the run gate admits from the store with NO fetch bases.
    const no_src = fixtureOptions(a, testing.io, &f, store, .{ .fetch_bases = &.{} });
    var greP = try run(no_src);
    defer greP.deinit(a);
    try testing.expectEqual(@as(usize, 2), greP.adopted_count);
    try testing.expectEqual(@as(usize, 0), greP.fetched_count);

    // Corrupt cache bytes (same length, wrong content) → corrupt, never adopted.
    var tmp2 = testing.tmpDir(.{});
    defer tmp2.cleanup();
    const store2 = try tmp2.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store2);
    const cache2 = try tmp2.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(cache2);
    const snap2 = try std.fs.path.join(a, &.{ cache2, "models--test--repo", "snapshots", rev });
    try std.Io.Dir.cwd().createDirPath(testing.io, snap2);
    const bad_a = try std.fs.path.join(a, &.{ snap2, "model.bin" });
    const corrupt = try a.alloc(u8, f.file_a.len);
    @memcpy(corrupt[0..7], "BADC0RE");
    @memset(corrupt[7..], 'z');
    try writeFileBytes(testing.io, bad_a, corrupt);
    const good_b = try std.fs.path.join(a, &.{ snap2, "notes.txt" });
    try writeFileBytes(testing.io, good_b, f.file_b);

    const opts2 = carl_rungate_opts(a, &f, store2, cache2);
    var rep3 = try adoptFromCache(opts2);
    defer rep3.deinit(a);
    try testing.expectEqual(@as(usize, 1), rep3.corrupt_count);
    try testing.expectEqual(@as(usize, 1), rep3.adopted_count); // notes.txt still adopted
    // The corrupt entry's object was never admitted.
    var hex_bad: [64]u8 = undefined;
    secp.toHex(&sha256OneShot(f.file_a), &hex_bad);
    const bad_obj = try objectPath(store2, hex_bad, a);
    defer a.free(bad_obj);
    const bs = std.Io.Dir.cwd().statFile(testing.io, bad_obj, .{}) catch null;
    try testing.expect(bs == null);

    // Missing cache file → missing (run-gate would fetch it later).
    var tmp3 = testing.tmpDir(.{});
    defer tmp3.cleanup();
    const store3 = try tmp3.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store3);
    const cache3 = try tmp3.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(cache3);
    const opts3 = carl_rungate_opts(a, &f, store3, cache3);
    var rep4 = try adoptFromCache(opts3);
    defer rep4.deinit(a);
    try testing.expectEqual(@as(usize, 2), rep4.missing_count);
    try testing.expectEqual(@as(usize, 0), rep4.adopted_count);
}

test "hf-adopt: untrusted signer rejected; tampered envelope rejected" {
    try secp.init(testing.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = try buildFixture(a);
    defer freeFixture(a, &f);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(store);

    // Trust record that does NOT pin the mirror signer.
    const rand_sk: secp.SecretKey = .{0x42} ** 32;
    const rand_pk = try secp.publicKeyFromSecret(rand_sk);
    const rk = try a.alloc(secp.PublicKey, 0);
    const tk = try a.alloc(trust.TrustKey, 1);
    tk[0] = .{ .key = rand_pk, .added_at = 900 };
    var neg_rec = trust.TrustRecord{
        .version = 1,
        .key_epoch = 1,
        .published_at = 900,
        .expires_at = 4102444800,
        .signer = rand_pk,
        .trust_keys = tk,
        .revoked = rk,
        .signature = undefined,
    };
    neg_rec.signature = try trust.sign(neg_rec, a, rand_sk);
    var opts = carl_rungate_opts(a, &f, store, "/nonexistent-cache");
    opts.trust_record = &neg_rec;
    if (adoptFromCache(opts)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.UntrustedSigner);

    // Tampered envelope domain tag → BadEnvelope (decode fails closed).
    var tampered = try a.dupe(u8, f.envelope);
    tampered[20] ^= 0xFF;
    var opts2 = carl_rungate_opts(a, &f, store, "/nonexistent-cache");
    opts2.envelope_bytes = tampered;
    if (adoptFromCache(opts2)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.BadEnvelope);

    // Well-formed envelope with a bogus signature → BadSignature.
    const manifest_bytes = try manifest.canonicalBytes(a, f.release);
    defer a.free(manifest_bytes);
    const bad_env = try mirror.encodeEnvelope(a, manifest_bytes, .{0} ** 64);
    defer a.free(bad_env);
    var opts3 = carl_rungate_opts(a, &f, store, "/nonexistent-cache");
    opts3.envelope_bytes = bad_env;
    if (adoptFromCache(opts3)) |*rep| {
        rep.deinit(a);
        return error.TestExpectedError;
    } else |err| try testing.expect(err == error.BadSignature);
}
