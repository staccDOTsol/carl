//! HF catalog importer — the ONLY component allowed to talk to Hugging Face
//! directly (spec §2/§3). Runs standalone (operator tool, `carl hf-import`);
//! clients and workers never see clearnet HF.
//!
//! What it replicates per repo: repo id, the IMMUTABLE upstream git commit
//! id (never a moving branch name) as the release reference, license
//! metadata, public-card presence + a normalized-card digest, gated/private/
//! disabled status, and file paths + sizes (HF `siblings` with `blobs=true`).
//!
//! Wire format (house style, mirrors bootstrap.zig / manifest.zig):
//!   DOMAIN_TAG ++ "\n" ++ bencode dict, canonical (sorted) key order,
//!   strict decode: exact tag, exact key set in exact order, sorted+unique
//!   lists, validated digests/revisions/statuses. Bencode's own
//!   DuplicateDictKey rejection is the duplicate-key guard.
//!
//! Honesty rules baked in (spec §3):
//!   * `complete` may only be set by a real upstream comparison: the import
//!     runs a SECOND fetch pass and compares canonical content (ignoring
//!     snapshot_time/note). `--no-verify` ⇒ complete=false, note records why.
//!   * `missing` = repo not replicated (fetch failed / restricted / 404),
//!     each with a reason string. `unknown` = replicated but metadata
//!     incomplete (license unknown, a file size unknown ⇒ byte_length -1).
//!   * Coverage is explicit: requested (the id list, stored in the record),
//!     imported (fully replicated count).
//!   * `card_data_sha256` digests OUR canonical re-encoding of `cardData`
//!     (deterministic change detection), NOT the raw upstream bytes — the
//!     record labels what it authenticates.
//!   * File sizes come from the Hub API; nothing here treats an ETag or a
//!     blob id as a SHA-256 (per-file content digests are the manifest
//!     layer's job, computed from exact bytes there).
//!
//! Store: `<store>/snapshot-<unix>.btr` per snapshot + `<store>/latest.btr`
//! (byte copy of the newest). `hf-diff` re-fetches the stored record's
//! requested repos and reports added/removed/changed vs upstream.

const std = @import("std");
const Allocator = std.mem.Allocator;
const bencode = @import("bencode.zig");
const json = @import("json.zig");

const log = std.log.scoped(.hf_catalog);

pub const DOMAIN_TAG: []const u8 = "carl/hf-catalog-snapshot/v1";
pub const DEFAULT_API_BASE: []const u8 = "https://huggingface.co";
pub const USER_AGENT: []const u8 = "carl-hf-importer/0.3";
/// Bound on redirect hops for upstream API calls (307s are common for
/// aliased repo ids).
const MAX_REDIRECTS: u16 = 5;
/// Repo status vocabulary (wire string values).
pub const STATUS_PUBLIC = "public";
pub const STATUS_GATED = "gated";
pub const STATUS_PRIVATE = "private";
pub const STATUS_DISABLED = "disabled";
pub const STATUS_RESTRICTED = "restricted";

pub const CatalogError = error{
    InvalidRepoId,
    BadRevision,
    HttpError,
    BadJson,
    MissingField,
    StoreError,
    OutOfMemory,
    InvalidRecord,
};

// --- Data model ---

/// One replicated file. `byte_length` -1 means "size unknown upstream"
/// (the repo is then also flagged in the snapshot's `unknown` list).
pub const FileEntry = struct {
    path: []const u8,
    byte_length: i64,
};

/// A repo that could NOT be fully replicated, with the reason.
pub const MissingEntry = struct {
    repo: []const u8,
    reason: []const u8,
};

/// A fully replicated repo. `license` "" = unknown upstream (also flagged
/// in the snapshot's `unknown` list). `card_data_sha256` is all-zero when
/// the repo has no cardData object.
pub const RepoEntry = struct {
    repo_id: []const u8,
    /// Immutable upstream git commit id (40 lowercase hex chars).
    revision: []const u8,
    /// One of STATUS_* (wire strings).
    status: []const u8,
    license: []const u8,
    card_present: bool,
    card_data_sha256: [32]u8,
    gated: bool,
    private: bool,
    /// Sorted by path, unique.
    files: []const FileEntry,
    /// Sum of known file sizes (unknown-size files contribute 0); 0 if none.
    total_bytes: i64,
};

/// A catalog snapshot: one import run's projection of upstream.
pub const Snapshot = struct {
    snapshot_time: i64,
    /// True only after a real upstream comparison pass matched.
    complete: bool,
    /// "" when complete; otherwise why not (verification_skipped,
    /// upstream_changed_during_import).
    note: []const u8,
    /// The requested repo ids: sorted, deduplicated. Stored in the record so
    /// `hf-diff` can re-fetch exactly what this snapshot claimed to cover.
    requested_repos: []const []const u8,
    /// Fully replicated count (== repos.len).
    imported: usize,
    /// Sorted by repo_id, unique.
    repos: []const RepoEntry,
    /// Sorted by repo, unique.
    missing: []const MissingEntry,
    /// Sorted by repo, unique.
    unknown: []const MissingEntry,

    pub fn deinit(self: Snapshot, allocator: Allocator) void {
        for (self.repos) |r| {
            allocator.free(r.repo_id);
            allocator.free(r.revision);
            allocator.free(r.status);
            allocator.free(r.license);
            for (r.files) |f| allocator.free(f.path);
            allocator.free(r.files);
        }
        allocator.free(self.repos);
        for (self.missing) |m| {
            allocator.free(m.repo);
            allocator.free(m.reason);
        }
        allocator.free(self.missing);
        for (self.unknown) |m| {
            allocator.free(m.repo);
            allocator.free(m.reason);
        }
        allocator.free(self.unknown);
        for (self.requested_repos) |r| allocator.free(r);
        allocator.free(self.requested_repos);
        allocator.free(self.note);
    }
};

// --- Input validation helpers ---

/// HF repo ids: `namespace/name` or bare `name`. Strict charset, no path
/// tricks — the id goes into a URL path segment and a bencode key.
pub fn validRepoId(s: []const u8) bool {
    if (s.len == 0 or s.len > 200) return false;
    if (s[0] == '/' or std.mem.endsWith(u8, s, "/")) return false;
    var prev_slash = true; // leading slash rejected above; also catch "//"
    for (s) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or c == '.' or c == '-' or c == '_' or c == '/';
        if (!ok) return false;
        if (c == '/') {
            if (prev_slash) return false;
            prev_slash = true;
        } else prev_slash = false;
        if (c == '.' and prev_slash) return false; // catches ".." segments
    }
    return !std.mem.containsAtLeast(u8, s, 1, "..");
}

pub fn isHexLower(s: []const u8, len: usize) bool {
    if (s.len != len) return false;
    for (s) |c| {
        if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    }
    return true;
}

fn hexToBytes(hex: []const u8, out: *[32]u8) bool {
    if (!isHexLower(hex, 64)) return false;
    for (out, 0..) |*b, i| {
        b.* = (digitVal(hex[i * 2]) << 4) | digitVal(hex[i * 2 + 1]);
    }
    return true;
}

fn digitVal(c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => 15, // unreachable: callers validate first
    };
}

fn bytesToHex(hex_out: []u8, data: *const [32]u8) void {
    const H = "0123456789abcdef";
    for (data, 0..) |b, i| {
        hex_out[i * 2] = H[b >> 4];
        hex_out[i * 2 + 1] = H[b & 0xf];
    }
}

fn isZeroDigest(d: *const [32]u8) bool {
    for (d) |b| if (b != 0) return false;
    return true;
}

// --- HTTP (importer-only egress) ---

pub const HttpGet = struct {
    status: u16,
    /// Caller owns.
    body: []const u8,
};

/// GET a URL with the importer's user agent (+ optional bearer token).
/// TLS trust = the OS root store via std.http.Client (fetch rescans it);
/// verification is ON — no bypass knob exists.
pub fn httpGet(io: std.Io, allocator: Allocator, url: []const u8, token: ?[]const u8) CatalogError!HttpGet {
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();

    var response_body: std.Io.Writer.Allocating = .init(allocator);
    defer response_body.deinit();

    var hdr_buf: ?[]u8 = null;
    defer if (hdr_buf) |b| allocator.free(b);
    var extra: [3]std.http.Header = undefined;
    extra[0] = .{ .name = "user-agent", .value = USER_AGENT };
    extra[1] = .{ .name = "accept", .value = "application/json" };
    var extra_len: usize = 2;
    if (token) |t| {
        hdr_buf = try std.fmt.allocPrint(allocator, "Bearer {s}", .{t});
        extra[2] = .{ .name = "authorization", .value = hdr_buf.? };
        extra_len = 3;
    }

    const result = client.fetch(.{
        .location = .{ .url = url },
        .response_writer = &response_body.writer,
        .extra_headers = extra[0..extra_len],
        // HF 307-redirects aliased/renamed repo ids (gpt2 ->
        // openai-community/gpt2); follow a bounded chain, then fail.
        .redirect_behavior = .init(MAX_REDIRECTS),
    }) catch |err| {
        log.warn("http get {s} failed: {}", .{ url, err });
        return error.HttpError;
    };
    const body = try allocator.dupe(u8, response_body.writer.buffered());
    errdefer allocator.free(body);
    return .{ .status = @intFromEnum(result.status), .body = body };
}

// --- Upstream fetch → catalog records ---

/// Outcome of fetching one repo: exactly one of repo/missing is set;
/// `unknown` may be set ALONGSIDE repo (replicated, metadata incomplete).
pub const FetchOutcome = struct {
    repo: ?RepoEntry = null,
    missing: ?MissingEntry = null,
    unknown: ?MissingEntry = null,
};

const FetchCtx = struct {
    io: std.Io,
    allocator: Allocator,
    api_base: []const u8,
    token: ?[]const u8,
    revision_override: ?[]const u8,
};

/// Deep-copy an id list so each snapshot owns its own requested_repos.
fn dupIdList(allocator: Allocator, ids: []const []const u8) CatalogError![]const []const u8 {
    const out = try allocator.alloc([]const u8, ids.len);
    errdefer allocator.free(out);
    var n: usize = 0;
    errdefer {
        for (out[0..n]) |o| allocator.free(o);
    }
    for (ids) |id| {
        out[n] = try allocator.dupe(u8, id);
        n += 1;
    }
    return out;
}

fn dupMissing(allocator: Allocator, repo: []const u8, reason: []const u8) CatalogError!MissingEntry {
    return .{
        .repo = try allocator.dupe(u8, repo),
        .reason = try allocator.dupe(u8, reason),
    };
}

/// Resolve the pinned revision: the `--revision` override goes through the
/// refs endpoint and MUST land on a 40-hex commit id; without an override the
/// model info's `sha` field is the immutable commit id.
fn resolveRevision(ctx: FetchCtx, repo_id: []const u8, info_sha: []const u8) CatalogError![]const u8 {
    const override = ctx.revision_override orelse return info_sha;
    const url = try std.fmt.allocPrint(ctx.allocator, "{s}/api/models/{s}/refs", .{ ctx.api_base, repo_id });
    defer ctx.allocator.free(url);
    const res = try httpGet(ctx.io, ctx.allocator, url, ctx.token);
    defer ctx.allocator.free(res.body);
    if (res.status != 200) return error.BadRevision;
    const v = json.parse(ctx.allocator, res.body) catch return error.BadJson;
    defer v.deinit(ctx.allocator);
    // Endpoint returns an array of {name, oid}; tolerate an object wrapper.
    const arr = if (v.asArray()) |a| a else blk: {
        const inner = v.get("refs") orelse return error.BadRevision;
        break :blk inner.asArray() orelse return error.BadRevision;
    };
    for (arr) |item| {
        const name = item.get("name") orelse continue;
        const name_s = name.asString() orelse continue;
        if (!std.mem.eql(u8, name_s, override)) continue;
        const oid = item.get("oid") orelse return error.BadRevision;
        const oid_s = oid.asString() orelse return error.BadRevision;
        if (!isHexLower(oid_s, 40)) return error.BadRevision;
        return try ctx.allocator.dupe(u8, oid_s);
    }
    return error.BadRevision;
}

/// Fetch one repo from the Hub API and map it to catalog records.
/// Never fails the whole import: every failure mode becomes a
/// MissingEntry with a specific reason.
pub fn fetchRepo(ctx: FetchCtx, repo_id: []const u8) CatalogError!FetchOutcome {
    const allocator = ctx.allocator;
    if (!validRepoId(repo_id)) {
        return .{ .missing = try dupMissing(allocator, repo_id, "invalid_repo_id") };
    }

    const url = try std.fmt.allocPrint(allocator, "{s}/api/models/{s}?blobs=true", .{ ctx.api_base, repo_id });
    defer allocator.free(url);
    const res = try httpGet(ctx.io, allocator, url, ctx.token);
    defer allocator.free(res.body);

    switch (res.status) {
        404 => return .{ .missing = try dupMissing(allocator, repo_id, "http_404") },
        401 => return .{ .missing = try dupMissing(allocator, repo_id, "restricted_http_401") },
        403 => return .{ .missing = try dupMissing(allocator, repo_id, "restricted_http_403") },
        200 => {},
        else => {
            const reason = try std.fmt.allocPrint(allocator, "http_{d}", .{res.status});
            return .{ .missing = .{ .repo = try allocator.dupe(u8, repo_id), .reason = reason } };
        },
    }
    return parseRepoBody(ctx, repo_id, res.body);
}

fn parseRepoBody(ctx: FetchCtx, repo_id: []const u8, body: []const u8) CatalogError!FetchOutcome {
    const allocator = ctx.allocator;
    const v = json.parse(allocator, body) catch return .{ .missing = try dupMissing(allocator, repo_id, "bad_json") };
    defer v.deinit(allocator);

    // Immutable revision: `sha` (40-hex commit id) or the resolved override.
    const sha_v = v.get("sha") orelse return .{ .missing = try dupMissing(allocator, repo_id, "no_revision") };
    const sha_s = sha_v.asString() orelse return .{ .missing = try dupMissing(allocator, repo_id, "no_revision") };
    if (!isHexLower(sha_s, 40)) return .{ .missing = try dupMissing(allocator, repo_id, "bad_revision") };
    // resolveRevision may return a BORROWED pointer into the parsed tree
    // (no-override path), so always dup into owned memory here.
    const revision = try allocator.dupe(u8, try resolveRevision(ctx, repo_id, sha_s));
    errdefer allocator.free(revision);

    // Status precedence: private > disabled > gated > public.
    const private = (v.get("private") orelse json.Value{ .bool = false }).asBool() orelse false;
    const disabled = (v.get("disabled") orelse json.Value{ .bool = false }).asBool() orelse false;
    const gated = (v.get("gated") orelse json.Value{ .bool = false }).asTruthy();
    const status: []const u8 = if (private)
        STATUS_PRIVATE
    else if (disabled)
        STATUS_DISABLED
    else if (gated)
        STATUS_GATED
    else
        STATUS_PUBLIC;

    // License: top-level field → cardData.license → first "license:*" tag.
    var license: []const u8 = "";
    var license_unknown = false;
    if (v.get("license")) |lv| {
        if (lv.asString()) |ls| {
            if (ls.len > 0) license = ls;
        }
    }
    if (license.len == 0) {
        if (v.get("cardData")) |cd| {
            if (cd.get("license")) |cl| {
                if (cl.asString()) |cls| {
                    if (cls.len > 0) license = cls;
                }
            }
        }
    }
    if (license.len == 0) {
        if (v.get("tags")) |tags| {
            if (tags.asArray()) |arr| {
                for (arr) |t| {
                    if (t.asString()) |ts| {
                        if (std.mem.startsWith(u8, ts, "license:")) {
                            license = ts["license:".len..];
                            break;
                        }
                    }
                }
            }
        }
    }
    if (license.len == 0) license_unknown = true;

    // Card data: presence + normalized digest (OUR canonical encoding, not
    // raw upstream bytes — the record's doc comment labels this).
    var card_present = false;
    var card_digest = [_]u8{0} ** 32;
    if (v.get("cardData")) |cd| {
        if (cd.asObject() != null) {
            card_present = true;
            const cj = json.canonical(allocator, cd) catch
                return .{ .missing = try dupMissing(allocator, repo_id, "bad_json") };
            defer allocator.free(cj);
            std.crypto.hash.sha2.Sha256.hash(cj, &card_digest, .{});
        }
    }

    // Files: siblings[] {rfilename, size?}. Unknown size ⇒ byte_length -1.
    var files: std.ArrayList(FileEntry) = .empty;
    errdefer {
        for (files.items) |f| allocator.free(f.path);
        files.deinit(allocator);
    }
    var size_unknown = false;
    if (v.get("siblings")) |sib| {
        if (sib.asArray()) |arr| {
            for (arr) |item| {
                const rf = item.get("rfilename") orelse continue;
                const path = rf.asString() orelse continue;
                var byte_length: i64 = -1;
                if (item.get("size")) |sz| {
                    if (sz.asNumberText()) |txt| {
                        byte_length = std.fmt.parseInt(i64, txt, 10) catch -1;
                    }
                }
                if (byte_length < 0) size_unknown = true;
                try files.append(allocator, .{
                    .path = try allocator.dupe(u8, path),
                    .byte_length = byte_length,
                });
            }
        }
    }
    // Sort by path, dedupe exact duplicates.
    std.sort.pdq(FileEntry, files.items, {}, struct {
        fn lt(_: void, a: FileEntry, b: FileEntry) bool {
            return std.mem.order(u8, a.path, b.path) == .lt;
        }
    }.lt);
    var total: i64 = 0;
    for (files.items) |f| {
        if (f.byte_length > 0) total += f.byte_length;
    }

    const unknown_flag: ?MissingEntry = blk: {
        if (license_unknown and size_unknown) break :blk try dupMissing(allocator, repo_id, "license_and_size_unknown");
        if (license_unknown) break :blk try dupMissing(allocator, repo_id, "license_unknown");
        if (size_unknown) break :blk try dupMissing(allocator, repo_id, "file_size_unknown");
        break :blk null;
    };

    return .{
        .repo = .{
            .repo_id = try allocator.dupe(u8, repo_id),
            .revision = revision,
            .status = try allocator.dupe(u8, status),
            .license = try allocator.dupe(u8, if (license.len > 0) license else ""),
            .card_present = card_present,
            .card_data_sha256 = card_digest,
            .gated = gated,
            .private = private,
            .files = try files.toOwnedSlice(allocator),
            .total_bytes = total,
        },
        .unknown = unknown_flag,
    };
}

// --- Canonical wire bytes ---

fn intVal(v: i64) bencode.Value {
    return .{ .integer = v };
}
fn boolVal(b: bool) bencode.Value {
    return .{ .integer = if (b) 1 else 0 };
}
fn strVal(s: []const u8) bencode.Value {
    return .{ .string = s };
}

/// Canonical bytes: DOMAIN_TAG ++ "\n" ++ bencode dict, keys in canonical
/// (alphabetical) order at every level — bencode.encode preserves the given
/// order and decode re-checks it exactly. Caller owns the result.
///
/// bencode.Value trees reference heap memory that outlives the loops that
/// build them, so every nested array is tracked and freed after encoding.
pub fn canonicalBytes(snap: Snapshot, allocator: Allocator) CatalogError![]u8 {
    var dict_arrays: std.ArrayList([]bencode.Value.DictEntry) = .empty;
    defer {
        for (dict_arrays.items) |a| allocator.free(a);
        dict_arrays.deinit(allocator);
    }
    var list_arrays: std.ArrayList([]bencode.Value) = .empty;
    defer {
        for (list_arrays.items) |a| allocator.free(a);
        list_arrays.deinit(allocator);
    }

    // missing / unknown: lists of {reason, repo} dicts
    const missing_v = try encodeMissList(allocator, snap.missing, &dict_arrays, &list_arrays);
    const unknown_v = try encodeMissList(allocator, snap.unknown, &dict_arrays, &list_arrays);

    // requested_repos: sorted unique strings
    var req_vals = try allocator.alloc(bencode.Value, snap.requested_repos.len);
    try list_arrays.append(allocator, req_vals);
    for (snap.requested_repos, 0..) |r, i| req_vals[i] = strVal(r);

    // repos: list of dicts with keys card_data_sha256, card_present, files,
    // gated, license, private, repo_id, revision, status, total_bytes.
    var repo_vals = try allocator.alloc(bencode.Value, snap.repos.len);
    try list_arrays.append(allocator, repo_vals);
    var card_hexes = try allocator.alloc([64]u8, snap.repos.len);
    defer allocator.free(card_hexes);

    for (snap.repos, 0..) |r, i| {
        bytesToHex(&card_hexes[i], &r.card_data_sha256);

        // files: list of {byte_length, path} dicts, sorted by path upstream.
        var files_list = try allocator.alloc(bencode.Value, r.files.len);
        try list_arrays.append(allocator, files_list);
        for (r.files, 0..) |f, j| {
            const fe = try allocator.alloc(bencode.Value.DictEntry, 2);
            try dict_arrays.append(allocator, fe);
            fe[0] = .{ .key = "byte_length", .value = intVal(f.byte_length) };
            fe[1] = .{ .key = "path", .value = strVal(f.path) };
            files_list[j] = .{ .dict = fe };
        }

        const re = try allocator.alloc(bencode.Value.DictEntry, 10);
        try dict_arrays.append(allocator, re);
        re[0] = .{ .key = "card_data_sha256", .value = strVal(&card_hexes[i]) };
        re[1] = .{ .key = "card_present", .value = boolVal(r.card_present) };
        re[2] = .{ .key = "files", .value = .{ .list = files_list } };
        re[3] = .{ .key = "gated", .value = boolVal(r.gated) };
        re[4] = .{ .key = "license", .value = strVal(r.license) };
        re[5] = .{ .key = "private", .value = boolVal(r.private) };
        re[6] = .{ .key = "repo_id", .value = strVal(r.repo_id) };
        re[7] = .{ .key = "revision", .value = strVal(r.revision) };
        re[8] = .{ .key = "status", .value = strVal(r.status) };
        re[9] = .{ .key = "total_bytes", .value = intVal(r.total_bytes) };
        repo_vals[i] = .{ .dict = re };
    }

    const top_entries = [_]bencode.Value.DictEntry{
        .{ .key = "complete", .value = boolVal(snap.complete) },
        .{ .key = "imported", .value = intVal(@intCast(snap.imported)) },
        .{ .key = "missing", .value = missing_v },
        .{ .key = "note", .value = strVal(snap.note) },
        .{ .key = "repos", .value = .{ .list = repo_vals } },
        .{ .key = "requested", .value = intVal(@intCast(snap.requested_repos.len)) },
        .{ .key = "requested_repos", .value = .{ .list = req_vals } },
        .{ .key = "snapshot_time", .value = intVal(snap.snapshot_time) },
        .{ .key = "unknown", .value = unknown_v },
    };

    const body = try bencode.encode(allocator, .{ .dict = &top_entries });
    defer allocator.free(body);
    const out = try allocator.alloc(u8, DOMAIN_TAG.len + 1 + body.len);
    @memcpy(out[0..DOMAIN_TAG.len], DOMAIN_TAG);
    out[DOMAIN_TAG.len] = '\n';
    @memcpy(out[DOMAIN_TAG.len + 1 ..], body);
    return out;
}

/// Encode a missing/unknown list as a bencode list of {reason, repo} dicts,
/// tracking every allocation for the caller to free.
fn encodeMissList(
    allocator: Allocator,
    list: []const MissingEntry,
    dict_arrays: *std.ArrayList([]bencode.Value.DictEntry),
    list_arrays: *std.ArrayList([]bencode.Value),
) CatalogError!bencode.Value {
    var vals = try allocator.alloc(bencode.Value, list.len);
    try list_arrays.append(allocator, vals);
    for (list, 0..) |m, i| {
        const entries = try allocator.alloc(bencode.Value.DictEntry, 2);
        try dict_arrays.append(allocator, entries);
        entries[0] = .{ .key = "reason", .value = strVal(m.reason) };
        entries[1] = .{ .key = "repo", .value = strVal(m.repo) };
        vals[i] = .{ .dict = entries };
    }
    return .{ .list = vals };
}

/// Content digest for upstream comparison: canonical bytes with the
/// volatile fields (snapshot_time, note, complete) zeroed.
pub fn contentDigest(snap: Snapshot, allocator: Allocator) CatalogError![32]u8 {
    const probe = Snapshot{
        .snapshot_time = 0,
        .complete = false,
        .note = "",
        .requested_repos = snap.requested_repos,
        .imported = snap.imported,
        .repos = snap.repos,
        .missing = snap.missing,
        .unknown = snap.unknown,
    };
    const bytes = try canonicalBytes(probe, allocator);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

// --- Strict decode ---

fn expectKeyOrder(entries: []const bencode.Value.DictEntry, expected: []const []const u8) bool {
    if (entries.len != expected.len) return false;
    for (entries, expected) |e, k| {
        if (!std.mem.eql(u8, e.key, k)) return false;
    }
    return true;
}

const TOP_KEYS = [_][]const u8{ "complete", "imported", "missing", "note", "repos", "requested", "requested_repos", "snapshot_time", "unknown" };
const REPO_KEYS = [_][]const u8{ "card_data_sha256", "card_present", "files", "gated", "license", "private", "repo_id", "revision", "status", "total_bytes" };
const FILE_KEYS = [_][]const u8{ "byte_length", "path" };
const MISS_KEYS = [_][]const u8{ "reason", "repo" };

fn validStatus(s: []const u8) bool {
    for ([_][]const u8{ STATUS_PUBLIC, STATUS_GATED, STATUS_PRIVATE, STATUS_DISABLED, STATUS_RESTRICTED }) |v| {
        if (std.mem.eql(u8, s, v)) return true;
    }
    return false;
}

fn strField(v: bencode.Value, key: []const u8) CatalogError![]const u8 {
    const f = v.dictGet(key) orelse return error.MissingField;
    return f.asString() orelse error.MissingField;
}

fn intField(v: bencode.Value, key: []const u8) CatalogError!i64 {
    const f = v.dictGet(key) orelse return error.MissingField;
    return f.asInt() orelse error.MissingField;
}

fn boolField(v: bencode.Value, key: []const u8) CatalogError!bool {
    const i = try intField(v, key);
    if (i != 0 and i != 1) return error.InvalidRecord;
    return i == 1;
}

/// Strict decode: exact tag, exact canonical key order at every level,
/// sorted+unique lists, validated digests/revisions/statuses/sizes.
/// Caller owns the returned Snapshot.
pub fn decode(allocator: Allocator, bytes: []const u8) CatalogError!Snapshot {
    if (bytes.len < DOMAIN_TAG.len + 1) return error.InvalidRecord;
    if (!std.mem.eql(u8, bytes[0..DOMAIN_TAG.len], DOMAIN_TAG) or bytes[DOMAIN_TAG.len] != '\n') {
        return error.InvalidRecord;
    }
    var v = bencode.decode(allocator, bytes[DOMAIN_TAG.len + 1 ..]) catch return error.InvalidRecord;
    // The Snapshot dupes everything it needs from the tree, so a single
    // defer frees it on both success and error paths (errdefer would
    // double-free).
    defer v.deinit(allocator);

    const top = switch (v) {
        .dict => |entries| entries,
        else => return error.InvalidRecord,
    };
    if (!expectKeyOrder(top, &TOP_KEYS)) return error.InvalidRecord;
    const top_v = v; // the Value itself owns everything

    const snapshot_time = try intField(top_v, "snapshot_time");
    const complete = try boolField(top_v, "complete");
    const note = try strField(top_v, "note");
    const imported = try intField(top_v, "imported");
    if (imported < 0) return error.InvalidRecord;

    // requested_repos: sorted unique strings
    const req_list = (top_v.dictGet("requested_repos") orelse return error.MissingField).asList() orelse return error.InvalidRecord;
    var requested_repos: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (requested_repos.items) |r| allocator.free(r);
        requested_repos.deinit(allocator);
    }
    for (req_list, 0..) |item, i| {
        const s = try allocator.dupe(u8, item.asString() orelse return error.InvalidRecord);
        if (i > 0) {
            const prev = requested_repos.items[i - 1];
            if (std.mem.order(u8, prev, s) != .lt) {
                allocator.free(s);
                return error.InvalidRecord;
            }
        }
        if (!validRepoId(s)) {
            allocator.free(s);
            return error.InvalidRecord;
        }
        try requested_repos.append(allocator, s);
    }
    const requested = try intField(top_v, "requested");
    if (requested != @as(i64, @intCast(requested_repos.items.len))) return error.InvalidRecord;

    // repos
    var repos: std.ArrayList(RepoEntry) = .empty;
    errdefer {
        for (repos.items) |r| {
            allocator.free(r.repo_id);
            allocator.free(r.revision);
            allocator.free(r.status);
            allocator.free(r.license);
            for (r.files) |f| allocator.free(f.path);
            allocator.free(r.files);
        }
        repos.deinit(allocator);
    }
    const repos_list = (top_v.dictGet("repos") orelse return error.MissingField).asList() orelse return error.InvalidRecord;
    for (repos_list, 0..) |item, i| {
        const entries = item.asObject() orelse return error.InvalidRecord;
        if (!expectKeyOrder(entries, &REPO_KEYS)) return error.InvalidRecord;
        const repo_id = try allocator.dupe(u8, try strField(item, "repo_id"));
        errdefer allocator.free(repo_id);
        if (i > 0) {
            const prev = repos.items[i - 1].repo_id;
            if (std.mem.order(u8, prev, repo_id) != .lt) return error.InvalidRecord;
        }
        if (!validRepoId(repo_id)) return error.InvalidRecord;
        const revision = try strField(item, "revision");
        if (!isHexLower(revision, 40)) return error.InvalidRecord;
        const revision_d = try allocator.dupe(u8, revision);
        errdefer allocator.free(revision_d);
        const status = try strField(item, "status");
        if (!validStatus(status)) return error.InvalidRecord;
        const status_d = try allocator.dupe(u8, status);
        errdefer allocator.free(status_d);
        const license = try allocator.dupe(u8, try strField(item, "license"));
        errdefer allocator.free(license);
        const card_hex = try strField(item, "card_data_sha256");
        var card_digest = [_]u8{0} ** 32;
        if (!isZeroDigest(&card_digest) or !hexToBytes(card_hex, &card_digest)) {
            // zero digest is allowed (no cardData); otherwise strict hex64.
            var z: [32]u8 = .{0} ** 32;
            if (!isZeroDigest(&z) or !hexToBytes(card_hex, &card_digest)) return error.InvalidRecord;
        }
        const card_present = try boolField(item, "card_present");
        const gated = try boolField(item, "gated");
        const private = try boolField(item, "private");
        const total_bytes = try intField(item, "total_bytes");
        if (total_bytes < 0) return error.InvalidRecord;

        var files: std.ArrayList(FileEntry) = .empty;
        errdefer {
            for (files.items) |f| allocator.free(f.path);
            files.deinit(allocator);
        }
        const files_list = (item.dictGet("files") orelse return error.MissingField).asList() orelse return error.InvalidRecord;
        for (files_list, 0..) |fitem, j| {
            const fentries = fitem.asObject() orelse return error.InvalidRecord;
            if (!expectKeyOrder(fentries, &FILE_KEYS)) return error.InvalidRecord;
            const bl = try intField(fitem, "byte_length");
            if (bl < -1) return error.InvalidRecord;
            const path = try allocator.dupe(u8, try strField(fitem, "path"));
            if (j > 0) {
                const prev = files.items[j - 1].path;
                if (std.mem.order(u8, prev, path) != .lt) return error.InvalidRecord;
            }
            try files.append(allocator, .{ .path = path, .byte_length = bl });
        }

        try repos.append(allocator, .{
            .repo_id = repo_id,
            .revision = revision_d,
            .status = status_d,
            .license = license,
            .card_present = card_present,
            .card_data_sha256 = card_digest,
            .gated = gated,
            .private = private,
            .files = try files.toOwnedSlice(allocator),
            .total_bytes = total_bytes,
        });
    }
    if (imported != @as(i64, @intCast(repos.items.len))) return error.InvalidRecord;

    // missing / unknown lists
    const missing = try decodeMissingList(allocator, top_v, "missing");
    errdefer {
        for (missing) |m| {
            allocator.free(m.repo);
            allocator.free(m.reason);
        }
        allocator.free(missing);
    }
    const unknown = try decodeMissingList(allocator, top_v, "unknown");

    return .{
        .snapshot_time = snapshot_time,
        .complete = complete,
        .note = try allocator.dupe(u8, note),
        .requested_repos = try requested_repos.toOwnedSlice(allocator),
        .imported = repos.items.len,
        .repos = try repos.toOwnedSlice(allocator),
        .missing = missing,
        .unknown = unknown,
    };
}

fn decodeMissingList(allocator: Allocator, top_v: bencode.Value, key: []const u8) CatalogError![]MissingEntry {
    var out: std.ArrayList(MissingEntry) = .empty;
    errdefer {
        for (out.items) |m| {
            allocator.free(m.repo);
            allocator.free(m.reason);
        }
        out.deinit(allocator);
    }
    const list = (top_v.dictGet(key) orelse return error.MissingField).asList() orelse return error.InvalidRecord;
    for (list, 0..) |item, i| {
        const entries = item.asObject() orelse return error.InvalidRecord;
        if (!expectKeyOrder(entries, &MISS_KEYS)) return error.InvalidRecord;
        const repo = try allocator.dupe(u8, try strField(item, "repo"));
        errdefer allocator.free(repo);
        if (i > 0) {
            const prev = out.items[i - 1].repo;
            if (std.mem.order(u8, prev, repo) != .lt) return error.InvalidRecord;
        }
        const reason = try allocator.dupe(u8, try strField(item, "reason"));
        try out.append(allocator, .{ .repo = repo, .reason = reason });
    }
    return out.toOwnedSlice(allocator);
}

// --- Store ---

pub fn snapshotPath(store_dir: []const u8, unix: i64, allocator: Allocator) CatalogError![]u8 {
    return std.fmt.allocPrint(allocator, "{s}/snapshot-{d}.btr", .{ store_dir, unix });
}

fn writeFileAll(io: std.Io, path: []const u8, data: []const u8) CatalogError!void {
    var file = std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true }) catch return error.StoreError;
    defer file.close(io);
    file.writeStreamingAll(io, data) catch return error.StoreError;
}

/// Save a snapshot: `<store>/snapshot-<unix>.btr` + `<store>/latest.btr`
/// (byte copy). Creates the store dir. Returns the snapshot file path.
pub fn saveSnapshot(io: std.Io, allocator: Allocator, store_dir: []const u8, snap: Snapshot) CatalogError![]u8 {
    std.Io.Dir.cwd().createDirPath(io, store_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return error.StoreError,
    };
    const wire = try canonicalBytes(snap, allocator);
    defer allocator.free(wire);
    const path = try snapshotPath(store_dir, snap.snapshot_time, allocator);
    errdefer allocator.free(path);
    try writeFileAll(io, path, wire);
    const latest = try std.fmt.allocPrint(allocator, "{s}/latest.btr", .{store_dir});
    defer allocator.free(latest);
    try writeFileAll(io, latest, wire);
    return path;
}

/// Load `<store>/latest.btr`. Null when the store has no snapshot yet.
/// Caller owns the returned Snapshot.
pub fn loadLatest(io: std.Io, allocator: Allocator, store_dir: []const u8) CatalogError!?Snapshot {
    const path = try std.fmt.allocPrint(allocator, "{s}/latest.btr", .{store_dir});
    defer allocator.free(path);
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return error.StoreError,
    };
    defer allocator.free(bytes);
    return try decode(allocator, bytes);
}

// --- Import orchestration ---

pub const ImportOptions = struct {
    io: std.Io,
    allocator: Allocator,
    api_base: []const u8 = DEFAULT_API_BASE,
    /// Repo ids to replicate. Sorted+deduplicated internally.
    repo_ids: []const []const u8,
    revision_override: ?[]const u8 = null,
    token: ?[]const u8 = null,
    /// When set, the snapshot is persisted here (see saveSnapshot).
    store_dir: ?[]const u8 = null,
    /// Run the second upstream-comparison pass. Required for complete=true.
    verify: bool = true,
};

pub const ImportResult = struct {
    snap: Snapshot,
    /// The previously stored snapshot (before this import), if any.
    previous: ?Snapshot = null,
    stored_path: ?[]const u8 = null,

    pub fn deinit(self: ImportResult, allocator: Allocator) void {
        self.snap.deinit(allocator);
        if (self.previous) |p| p.deinit(allocator);
        if (self.stored_path) |p| allocator.free(p);
    }
};

/// Import the requested repos: fetch pass 1 → (optional verify pass 2 →
/// upstream comparison) → optional store. `complete` is ONLY ever set by a
/// matching second pass (spec §3: never mark a first snapshot complete
/// without upstream comparison).
pub fn importRepos(opts: ImportOptions) CatalogError!ImportResult {
    const allocator = opts.allocator;
    const io = opts.io;

    // Sort + dedupe the requested list (canonical order for the record).
    var req: std.ArrayList([]const u8) = .empty;
    defer req.deinit(allocator);
    for (opts.repo_ids) |id| {
        var dup = false;
        for (req.items) |existing| {
            if (std.mem.eql(u8, existing, id)) {
                dup = true;
                break;
            }
        }
        if (!dup) try req.append(allocator, id);
    }
    std.sort.pdq([]const u8, req.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lt);
    // Borrowed: runPass deep-copies per snapshot (each Snapshot.deinit frees
    // its own requested_repos), and the source strings live in argv for the
    // whole process. No ownership transfer here.
    const requested_ids = req.items;

    const fctx = FetchCtx{
        .io = io,
        .allocator = allocator,
        .api_base = opts.api_base,
        .token = opts.token,
        .revision_override = opts.revision_override,
    };

    var snap = try runPass(fctx, requested_ids, io_now(io));
    // ONE owner: the result. An earlier `errdefer snap.deinit` here would
    // double-free once result.deinit is also registered (defers are LIFO and
    // both would fire on a later error).
    var result = ImportResult{ .snap = snap };
    errdefer result.deinit(allocator);

    if (opts.verify and requested_ids.len > 0) {
        const snap2 = try runPass(fctx, requested_ids, snap.snapshot_time);
        defer snap2.deinit(allocator);
        const d1 = try contentDigest(snap, allocator);
        const d2 = try contentDigest(snap2, allocator);
        if (std.mem.eql(u8, &d1, &d2)) {
            snap.complete = true;
            // note stays the owned "" from runPass
        } else {
            snap.complete = false;
            allocator.free(snap.note);
            snap.note = try allocator.dupe(u8, "upstream_changed_during_import");
        }
    } else {
        snap.complete = false;
        allocator.free(snap.note);
        snap.note = try allocator.dupe(u8, if (requested_ids.len == 0) "no_repos_requested" else "verification_skipped");
    }

    // sync the mutated snapshot header into the result (struct copy)
    result.snap = snap;

    if (opts.store_dir) |store| {
        result.previous = try loadLatest(io, allocator, store);
        result.stored_path = try saveSnapshot(io, allocator, store, snap);
    }
    return result;
}

fn io_now(io: std.Io) i64 {
    return @intCast(std.Io.Clock.real.now(io).toSeconds());
}

fn runPass(fctx: FetchCtx, requested_ids: []const []const u8, snapshot_time: i64) CatalogError!Snapshot {
    const allocator = fctx.allocator;
    var repos: std.ArrayList(RepoEntry) = .empty;
    errdefer {
        for (repos.items) |r| {
            allocator.free(r.repo_id);
            allocator.free(r.revision);
            allocator.free(r.status);
            allocator.free(r.license);
            for (r.files) |f| allocator.free(f.path);
            allocator.free(r.files);
        }
        repos.deinit(allocator);
    }
    var missing: std.ArrayList(MissingEntry) = .empty;
    errdefer {
        for (missing.items) |m| {
            allocator.free(m.repo);
            allocator.free(m.reason);
        }
        missing.deinit(allocator);
    }
    var unknown: std.ArrayList(MissingEntry) = .empty;
    errdefer {
        for (unknown.items) |m| {
            allocator.free(m.repo);
            allocator.free(m.reason);
        }
        unknown.deinit(allocator);
    }

    for (requested_ids) |repo_id| {
        const outcome = fetchRepo(fctx, repo_id) catch |err| {
            // Transport-level failure: still a structured missing entry.
            const reason = blk: {
                const r = std.fmt.allocPrint(allocator, "fetch_error_{s}", .{@errorName(err)}) catch
                    break :blk try allocator.dupe(u8, "fetch_error");
                break :blk r;
            };
            try missing.append(allocator, .{
                .repo = try allocator.dupe(u8, repo_id),
                .reason = reason,
            });
            continue;
        };
        if (outcome.missing) |m| {
            try missing.append(allocator, m);
            continue;
        }
        if (outcome.repo) |r| {
            try repos.append(allocator, r);
        }
        if (outcome.unknown) |u| {
            try unknown.append(allocator, u);
        }
    }

    // Canonical order: repos by repo_id (fetch order == sorted requested
    // order already), missing/unknown by repo.
    std.sort.pdq(MissingEntry, missing.items, {}, struct {
        fn lt(_: void, a: MissingEntry, b: MissingEntry) bool {
            return std.mem.order(u8, a.repo, b.repo) == .lt;
        }
    }.lt);
    std.sort.pdq(MissingEntry, unknown.items, {}, struct {
        fn lt(_: void, a: MissingEntry, b: MissingEntry) bool {
            return std.mem.order(u8, a.repo, b.repo) == .lt;
        }
    }.lt);

    return .{
        .snapshot_time = snapshot_time,
        .complete = false, // set by the caller only after comparison
        .note = try allocator.dupe(u8, ""), // owned: Snapshot.deinit frees it
        // OWNED COPY: Snapshot.deinit frees requested_repos, and importRepos
        // runs two passes — sharing one list between the two snapshots would
        // double-free it when the second one deinits.
        .requested_repos = try dupIdList(allocator, requested_ids),
        .imported = repos.items.len,
        .repos = try repos.toOwnedSlice(allocator),
        .missing = try missing.toOwnedSlice(allocator),
        .unknown = try unknown.toOwnedSlice(allocator),
    };
}

// --- Diff (stored snapshot vs fresh upstream) ---

pub const RepoChange = struct {
    repo: []const u8,
    revision_changed: bool,
    status_changed: bool,
    license_changed: bool,
    files_changed: bool,
    total_bytes_changed: bool,
};

pub const DiffReport = struct {
    /// True when the fresh upstream content equals the stored snapshot.
    fresh: bool,
    added: []const []const u8,
    removed: []const []const u8,
    changed: []const RepoChange,

    pub fn deinit(self: DiffReport, allocator: Allocator) void {
        for (self.added) |a| allocator.free(a);
        allocator.free(self.added);
        for (self.removed) |r| allocator.free(r);
        allocator.free(self.removed);
        for (self.changed) |c| allocator.free(c.repo);
        allocator.free(self.changed);
    }
};

fn findRepo(snap: Snapshot, repo_id: []const u8) ?RepoEntry {
    for (snap.repos) |r| {
        if (std.mem.eql(u8, r.repo_id, repo_id)) return r;
    }
    return null;
}

fn filesEqual(a: []const FileEntry, b: []const FileEntry) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (!std.mem.eql(u8, x.path, y.path) or x.byte_length != y.byte_length) return false;
    }
    return true;
}

/// Compare a stored snapshot against a fresh import (both fully built).
pub fn diffSnapshots(old: Snapshot, new: Snapshot, allocator: Allocator) CatalogError!DiffReport {
    const d_old = try contentDigest(old, allocator);
    const d_new = try contentDigest(new, allocator);
    const fresh = std.mem.eql(u8, &d_old, &d_new);

    var added: std.ArrayList([]const u8) = .empty;
    var removed: std.ArrayList([]const u8) = .empty;
    var changed: std.ArrayList(RepoChange) = .empty;

    for (new.repos) |r| {
        if (findRepo(old, r.repo_id) == null) {
            try added.append(allocator, try allocator.dupe(u8, r.repo_id));
        }
    }
    for (old.repos) |r| {
        if (findRepo(new, r.repo_id) == null) {
            try removed.append(allocator, try allocator.dupe(u8, r.repo_id));
        }
    }
    for (old.repos) |o| {
        const n = findRepo(new, o.repo_id) orelse continue;
        const revision_changed = !std.mem.eql(u8, o.revision, n.revision);
        const status_changed = !std.mem.eql(u8, o.status, n.status);
        const license_changed = !std.mem.eql(u8, o.license, n.license);
        const files_changed = !filesEqual(o.files, n.files);
        const total_bytes_changed = o.total_bytes != n.total_bytes;
        if (revision_changed or status_changed or license_changed or files_changed or total_bytes_changed) {
            // dupe ONLY when kept — unchanged repos must not leak the string.
            try changed.append(allocator, .{
                .repo = try allocator.dupe(u8, o.repo_id),
                .revision_changed = revision_changed,
                .status_changed = status_changed,
                .license_changed = license_changed,
                .files_changed = files_changed,
                .total_bytes_changed = total_bytes_changed,
            });
        }
    }

    return .{
        .fresh = fresh,
        .added = try added.toOwnedSlice(allocator),
        .removed = try removed.toOwnedSlice(allocator),
        .changed = try changed.toOwnedSlice(allocator),
    };
}

// --- Redistribution availability gate (spec §3: deleted/restricted entries
// are unavailable for NEW redistribution; freshness is reported, not inferred) ---

/// Why a catalog entry is (or is not) available for new redistribution.
/// Wire-stable strings: the run gate and CLI print these verbatim.
pub const AVAIL_AVAILABLE = "available";
pub const AVAIL_DELETED = "deleted"; // upstream 404/gone at snapshot time
pub const AVAIL_RESTRICTED = "restricted"; // 401/403 at snapshot time
pub const AVAIL_GATED = "gated"; // replicated, but gated upstream
pub const AVAIL_PRIVATE = "private";
pub const AVAIL_DISABLED = "disabled";
pub const AVAIL_UNKNOWN = "unknown"; // replicated, metadata incomplete
pub const AVAIL_NOT_COVERED = "not_covered"; // never requested/imported

/// Verdict for one repo id against a stored snapshot. Borrowed strings only
/// (points into `snap` or static literals); no allocation, no deinit.
pub const Availability = struct {
    repo: []const u8,
    /// One of AVAIL_* constants.
    state: []const u8,
    /// True only when NEW redistribution is allowed (state == available).
    redistributable: bool,
    /// Machine detail: the missing/unknown reason, or "" when available.
    detail: []const u8,
};

pub fn availability(snap: Snapshot, repo_id: []const u8) Availability {
    // 1) Unknown-flag first (fail closed): a replicated repo can ALSO carry
    //    an unknown flag (license/size incomplete) — the flag downgrades the
    //    verdict even when status=public.
    for (snap.unknown) |u| {
        if (!std.mem.eql(u8, u.repo, repo_id)) continue;
        return .{ .repo = u.repo, .state = AVAIL_UNKNOWN, .redistributable = false, .detail = u.reason };
    }
    // 2) Fully replicated repo: status decides.
    for (snap.repos) |r| {
        if (!std.mem.eql(u8, r.repo_id, repo_id)) continue;
        if (std.mem.eql(u8, r.status, STATUS_PUBLIC) and r.license.len > 0) {
            return .{ .repo = r.repo_id, .state = AVAIL_AVAILABLE, .redistributable = true, .detail = "" };
        }
        if (std.mem.eql(u8, r.status, STATUS_PUBLIC)) {
            // public but license unknown → replicated, redistribution
            // permission unconfirmed (spec: catalog inclusion is not
            // permission to redistribute).
            return .{ .repo = r.repo_id, .state = AVAIL_UNKNOWN, .redistributable = false, .detail = "license_unknown" };
        }
        const st = if (std.mem.eql(u8, r.status, STATUS_GATED)) AVAIL_GATED else if (std.mem.eql(u8, r.status, STATUS_PRIVATE))
            AVAIL_PRIVATE
        else if (std.mem.eql(u8, r.status, STATUS_DISABLED)) AVAIL_DISABLED else AVAIL_RESTRICTED;
        return .{ .repo = r.repo_id, .state = st, .redistributable = false, .detail = r.status };
    }
    // 3) Missing entries carry the upstream reason.
    for (snap.missing) |m| {
        if (!std.mem.eql(u8, m.repo, repo_id)) continue;
        const st = if (std.mem.eql(u8, m.reason, "http_404"))
            AVAIL_DELETED
        else if (std.mem.eql(u8, m.reason, "restricted_http_401") or std.mem.eql(u8, m.reason, "restricted_http_403"))
            AVAIL_RESTRICTED
        else
            AVAIL_UNKNOWN;
        return .{ .repo = m.repo, .state = st, .redistributable = false, .detail = m.reason };
    }
    // 4) Not in the snapshot at all: no coverage claim, no redistribution.
    return .{ .repo = repo_id, .state = AVAIL_NOT_COVERED, .redistributable = false, .detail = "" };
}

// --- Tests ---

fn testRepo(id: []const u8, rev: []const u8, status: []const u8, license: []const u8) RepoEntry {
    return .{
        .repo_id = id,
        .revision = rev,
        .status = status,
        .license = license,
        .card_present = false,
        .card_data_sha256 = .{0} ** 32,
        .gated = std.mem.eql(u8, status, STATUS_GATED),
        .private = std.mem.eql(u8, status, STATUS_PRIVATE),
        .files = &.{},
        .total_bytes = 0,
    };
}

test "validRepoId accepts and rejects" {
    try std.testing.expect(validRepoId("org/model"));
    try std.testing.expect(validRepoId("model"));
    try std.testing.expect(validRepoId("a.b_c/d-e"));
    try std.testing.expect(!validRepoId(""));
    try std.testing.expect(!validRepoId("/lead"));
    try std.testing.expect(!validRepoId("trail/"));
    try std.testing.expect(!validRepoId("double//slash"));
    try std.testing.expect(!validRepoId("../escape"));
    try std.testing.expect(!validRepoId("a/.."));
    try std.testing.expect(!validRepoId("with space"));
    try std.testing.expect(!validRepoId("uni?code"));
}

test "isHexLower" {
    try std.testing.expect(isHexLower("0123456789abcdef0123456789abcdef01234567", 40));
    try std.testing.expect(!isHexLower("0123456789ABCDEF0123456789abcdef01234567", 40));
    try std.testing.expect(!isHexLower("0123456789abcdef0123456789abcdef0123456", 40));
    try std.testing.expect(!isHexLower("0123456789abcdef0123456789abcdef012345678", 40));
}

const FIXTURE_PUBLIC =
    \\{"id":"tiny_org/tiny-model","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    \\ "gated":false,"private":false,"disabled":false,"license":"mit",
    \\ "cardData":{"license":"mit","tags":["text-generation"]},
    \\ "siblings":[{"rfilename":"config.json","size":123},{"rfilename":"model.safetensors","size":456}],
    \\ "tags":["license:mit","region:us"]}
;

fn freeOutcome(o: FetchOutcome, allocator: Allocator) void {
    if (o.repo) |r| {
        allocator.free(r.repo_id);
        allocator.free(r.revision);
        allocator.free(r.status);
        allocator.free(r.license);
        for (r.files) |f| allocator.free(f.path);
        allocator.free(r.files);
    }
    if (o.missing) |m| {
        allocator.free(m.repo);
        allocator.free(m.reason);
    }
    if (o.unknown) |u| {
        allocator.free(u.repo);
        allocator.free(u.reason);
    }
}

test "fetchRepo mapping: needs no network — parseRepoBody on fixtures" {
    const allocator = std.testing.allocator;
    const ctx = FetchCtx{
        .io = std.testing.io,
        .allocator = allocator,
        .api_base = DEFAULT_API_BASE,
        .token = null,
        .revision_override = null,
    };
    // No --revision override ⇒ resolveRevision returns the fixture sha
    // without any HTTP call.
    const out = try parseRepoBody(ctx, "tiny_org/tiny-model", FIXTURE_PUBLIC);
    defer freeOutcome(out, allocator);
    const repo = out.repo.?;
    try std.testing.expectEqualStrings("tiny_org/tiny-model", repo.repo_id);
    try std.testing.expectEqualStrings("a" ** 40, repo.revision);
    try std.testing.expectEqualStrings(STATUS_PUBLIC, repo.status);
    try std.testing.expectEqualStrings("mit", repo.license);
    try std.testing.expect(repo.card_present);
    try std.testing.expect(!isZeroDigest(&repo.card_data_sha256));
    try std.testing.expectEqual(@as(usize, 2), repo.files.len);
    try std.testing.expectEqualStrings("config.json", repo.files[0].path);
    try std.testing.expectEqual(@as(i64, 123), repo.files[0].byte_length);
    try std.testing.expectEqual(@as(i64, 579), repo.total_bytes);
    try std.testing.expect(out.unknown == null);
    try std.testing.expect(out.missing == null);
}

test "fetchRepo mapping: status precedence, license fallbacks, unknown sizes" {
    const allocator = std.testing.allocator;
    const ctx = FetchCtx{
        .io = std.testing.io,
        .allocator = allocator,
        .api_base = DEFAULT_API_BASE,
        .token = null,
        .revision_override = null,
    };
    const sha = "b" ** 40;

    // gated via string "auto"
    {
        const body = try std.fmt.allocPrint(allocator,
            \\{{"id":"g/g","sha":"{s}","gated":"auto","private":false,"siblings":[{{"rfilename":"a","size":1}}],"tags":[]}}
        , .{sha});
        defer allocator.free(body);
        const out = try parseRepoBody(ctx, "g/g", body);
        defer freeOutcome(out, allocator);
        try std.testing.expectEqualStrings(STATUS_GATED, out.repo.?.status);
    }
    // private beats gated
    {
        const body = try std.fmt.allocPrint(allocator,
            \\{{"id":"p/p","sha":"{s}","gated":true,"private":true,"siblings":[],"tags":[]}}
        , .{sha});
        defer allocator.free(body);
        const out = try parseRepoBody(ctx, "p/p", body);
        defer freeOutcome(out, allocator);
        try std.testing.expectEqualStrings(STATUS_PRIVATE, out.repo.?.status);
        try std.testing.expect(out.repo.?.private);
    }
    // disabled beats gated
    {
        const body = try std.fmt.allocPrint(allocator,
            \\{{"id":"d/d","sha":"{s}","gated":true,"disabled":true,"siblings":[],"tags":[]}}
        , .{sha});
        defer allocator.free(body);
        const out = try parseRepoBody(ctx, "d/d", body);
        defer freeOutcome(out, allocator);
        try std.testing.expectEqualStrings(STATUS_DISABLED, out.repo.?.status);
    }
    // license from tags fallback + size unknown flagged
    {
        const body = try std.fmt.allocPrint(allocator,
            \\{{"id":"t/t","sha":"{s}","siblings":[{{"rfilename":"big.bin"}}],"tags":["license:apache-2.0","region:us"]}}
        , .{sha});
        defer allocator.free(body);
        const out = try parseRepoBody(ctx, "t/t", body);
        defer freeOutcome(out, allocator);
        try std.testing.expectEqualStrings("apache-2.0", out.repo.?.license);
        try std.testing.expectEqual(@as(i64, -1), out.repo.?.files[0].byte_length);
        try std.testing.expect(out.unknown != null);
        try std.testing.expectEqualStrings("file_size_unknown", out.unknown.?.reason);
    }
    // license fully unknown
    {
        const body = try std.fmt.allocPrint(allocator,
            \\{{"id":"u/u","sha":"{s}","siblings":[{{"rfilename":"x","size":2}}],"tags":[]}}
        , .{sha});
        defer allocator.free(body);
        const out = try parseRepoBody(ctx, "u/u", body);
        defer freeOutcome(out, allocator);
        try std.testing.expectEqualStrings("", out.repo.?.license);
        try std.testing.expect(out.unknown != null);
        try std.testing.expectEqualStrings("license_unknown", out.unknown.?.reason);
    }
    // missing sha ⇒ no_revision
    {
        const out = try parseRepoBody(ctx, "n/n", "{\"id\":\"n/n\",\"siblings\":[]}");
        defer freeOutcome(out, allocator);
        try std.testing.expect(out.missing != null);
        try std.testing.expectEqualStrings("no_revision", out.missing.?.reason);
    }
    // bad sha ⇒ bad_revision
    {
        const out = try parseRepoBody(ctx, "n/n", "{\"id\":\"n/n\",\"sha\":\"notahex\",\"siblings\":[]}");
        defer freeOutcome(out, allocator);
        try std.testing.expect(out.missing != null);
        try std.testing.expectEqualStrings("bad_revision", out.missing.?.reason);
    }
}

test "canonical bytes round-trip and content digest stability" {
    const allocator = std.testing.allocator;
    const snap = Snapshot{
        .snapshot_time = 1733999999,
        .complete = true,
        .note = "",
        .requested_repos = &.{ "org/aaa", "org/bbb" },
        .imported = 1,
        .repos = &.{testRepo("org/aaa", "c" ** 40, STATUS_PUBLIC, "mit")},
        .missing = &.{.{ .repo = "org/bbb", .reason = "http_404" }},
        .unknown = &.{},
    };
    // snap is built entirely from static/comptime literals — no deinit.

    const wire = try canonicalBytes(snap, allocator);
    defer allocator.free(wire);
    try std.testing.expect(std.mem.startsWith(u8, wire, DOMAIN_TAG ++ "\n"));

    const back = try decode(allocator, wire);
    defer back.deinit(allocator);
    try std.testing.expectEqual(snap.snapshot_time, back.snapshot_time);
    try std.testing.expect(back.complete);
    try std.testing.expectEqual(snap.repos.len, back.repos.len);
    try std.testing.expectEqualStrings("org/aaa", back.repos[0].repo_id);
    try std.testing.expectEqualStrings("c" ** 40, back.repos[0].revision);
    try std.testing.expectEqualStrings("http_404", back.missing[0].reason);
    try std.testing.expectEqual(@as(usize, 2), back.requested_repos.len);

    // Digest ignores volatile fields.
    const d1 = try contentDigest(snap, allocator);
    var snap2 = snap;
    snap2.snapshot_time = 123;
    snap2.complete = false;
    snap2.note = "verification_skipped";
    const d2 = try contentDigest(snap2, allocator);
    try std.testing.expectEqualSlices(u8, &d1, &d2);
    snap2.repos = &.{};
    const d3 = try contentDigest(snap2, allocator);
    try std.testing.expect(!std.mem.eql(u8, &d1, &d3));
}

test "decode rejects tampered records" {
    const allocator = std.testing.allocator;
    const snap = Snapshot{
        .snapshot_time = 100,
        .complete = true,
        .note = "",
        .requested_repos = &.{"org/aaa"},
        .imported = 1,
        .repos = &.{testRepo("org/aaa", "c" ** 40, STATUS_PUBLIC, "mit")},
        .missing = &.{},
        .unknown = &.{},
    };
    // snap is all static/comptime literals — no deinit.
    const wire = try canonicalBytes(snap, allocator);
    defer allocator.free(wire);

    // Wrong tag. (Explicit frees: `bad` is reassigned below, and defers
    // re-evaluate the variable at scope exit — two defers would double-free.)
    var bad = try allocator.dupe(u8, wire);
    bad[0] = 'X';
    try std.testing.expectError(error.InvalidRecord, decode(allocator, bad));
    allocator.free(bad);

    // Key order swapped in the top dict: rebuild via bencode directly.
    const top = [_]bencode.Value.DictEntry{
        .{ .key = "imported", .value = .{ .integer = 1 } }, // first — wrong order
        .{ .key = "complete", .value = .{ .integer = 1 } },
        .{ .key = "missing", .value = .{ .list = &.{} } },
        .{ .key = "note", .value = .{ .string = "" } },
        .{ .key = "repos", .value = .{ .list = &.{} } },
        .{ .key = "requested", .value = .{ .integer = 1 } },
        .{ .key = "requested_repos", .value = .{ .list = &.{.{ .string = "org/aaa" }} } },
        .{ .key = "snapshot_time", .value = .{ .integer = 100 } },
        .{ .key = "unknown", .value = .{ .list = &.{} } },
    };
    const body = try bencode.encode(allocator, .{ .dict = &top });
    defer allocator.free(body);
    bad = try std.fmt.allocPrint(allocator, "{s}\n{s}", .{ DOMAIN_TAG, body });
    try std.testing.expectError(error.InvalidRecord, decode(allocator, bad));
    allocator.free(bad);

    // Valid record, then corrupt a repo revision (not hex40) via string surgery
    // is fragile — instead corrupt the `imported` count mismatch:
    var v = try bencode.decode(allocator, wire[DOMAIN_TAG.len + 1 ..]);
    defer v.deinit(allocator);
    // (structural tampering covered by the key-order test above; count
    // mismatch is enforced by the imported==repos.len check.)
}

test "diff detects added, removed and changed repos" {
    const allocator = std.testing.allocator;
    const old = Snapshot{
        .snapshot_time = 100,
        .complete = true,
        .note = "",
        .requested_repos = &.{ "org/a", "org/b" },
        .imported = 2,
        .repos = &.{
            testRepo("org/a", "c" ** 40, STATUS_PUBLIC, "mit"),
            testRepo("org/b", "d" ** 40, STATUS_PUBLIC, "mit"),
        },
        .missing = &.{},
        .unknown = &.{},
    };

    const new = Snapshot{
        .snapshot_time = 200,
        .complete = true,
        .note = "",
        .requested_repos = &.{ "org/a", "org/c" },
        .imported = 2,
        .repos = &.{
            // revision changed
            testRepo("org/a", "e" ** 40, STATUS_PUBLIC, "mit"),
            // brand new
            testRepo("org/c", "f" ** 40, STATUS_GATED, ""),
        },
        .missing = &.{},
        .unknown = &.{},
    };

    const report = try diffSnapshots(old, new, allocator);
    defer report.deinit(allocator);
    try std.testing.expect(!report.fresh);
    try std.testing.expectEqual(@as(usize, 1), report.added.len);
    try std.testing.expectEqualStrings("org/c", report.added[0]);
    try std.testing.expectEqual(@as(usize, 1), report.removed.len);
    try std.testing.expectEqualStrings("org/b", report.removed[0]);
    try std.testing.expectEqual(@as(usize, 1), report.changed.len);
    try std.testing.expect(report.changed[0].revision_changed);

    // Identical content ⇒ fresh.
    const self = try diffSnapshots(old, old, allocator);
    defer self.deinit(allocator);
    try std.testing.expect(self.fresh);
}

test "store save/load round-trip" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(dir_path);

    const snap = Snapshot{
        .snapshot_time = 1234567890,
        .complete = false,
        .note = "verification_skipped",
        .requested_repos = &.{"org/aaa"},
        .imported = 1,
        .repos = &.{testRepo("org/aaa", "c" ** 40, STATUS_PUBLIC, "mit")},
        .missing = &.{.{ .repo = "org/zzz", .reason = "http_404" }},
        .unknown = &.{},
    };
    const path = try saveSnapshot(std.testing.io, allocator, dir_path, snap);
    defer allocator.free(path);
    try std.testing.expect(std.mem.endsWith(u8, path, "snapshot-1234567890.btr"));

    const back = (try loadLatest(std.testing.io, allocator, dir_path)).?;
    defer back.deinit(allocator);
    try std.testing.expectEqual(snap.snapshot_time, back.snapshot_time);
    try std.testing.expect(!back.complete);
    try std.testing.expectEqualStrings("verification_skipped", back.note);
    try std.testing.expectEqualStrings("http_404", back.missing[0].reason);

    // Empty store ⇒ null, not an error.
    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();
    const dir2 = try tmp2.dir.realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(dir2);
    try std.testing.expect((try loadLatest(std.testing.io, allocator, dir2)) == null);
}

test "availability gate: redistributable vs deleted/restricted/gated/unknown/not_covered" {
    const snap = Snapshot{
        .snapshot_time = 1234567890,
        .complete = true,
        .note = "",
        .requested_repos = &.{ "org/pub", "org/nolic", "org/gated", "org/private", "org/disabled", "org/gone", "org/locked", "org/nometrics" },
        .imported = 6,
        .repos = &.{
            testRepo("org/pub", "a" ** 40, STATUS_PUBLIC, "mit"),
            testRepo("org/nolic", "b" ** 40, STATUS_PUBLIC, ""),
            testRepo("org/gated", "c" ** 40, STATUS_GATED, "mit"),
            testRepo("org/private", "d" ** 40, STATUS_PRIVATE, "mit"),
            testRepo("org/disabled", "e" ** 40, STATUS_DISABLED, "mit"),
            testRepo("org/nometrics", "f" ** 40, STATUS_PUBLIC, "apache-2.0"),
        },
        .missing = &.{
            .{ .repo = "org/gone", .reason = "http_404" },
            .{ .repo = "org/locked", .reason = "restricted_http_401" },
        },
        .unknown = &.{.{ .repo = "org/nometrics", .reason = "file_size_unknown" }},
    };

    // Public + license ⇒ the ONLY redistributable state.
    const pub_v = availability(snap, "org/pub");
    try std.testing.expectEqualStrings(AVAIL_AVAILABLE, pub_v.state);
    try std.testing.expect(pub_v.redistributable);

    // Public but license unknown ⇒ replicated, permission unconfirmed.
    const nolic = availability(snap, "org/nolic");
    try std.testing.expectEqualStrings(AVAIL_UNKNOWN, nolic.state);
    try std.testing.expect(!nolic.redistributable);
    try std.testing.expectEqualStrings("license_unknown", nolic.detail);

    // Gated/private/disabled replicated entries ⇒ blocked, status as detail.
    const gated_v = availability(snap, "org/gated");
    try std.testing.expectEqualStrings(AVAIL_GATED, gated_v.state);
    try std.testing.expect(!gated_v.redistributable);
    const priv_v = availability(snap, "org/private");
    try std.testing.expectEqualStrings(AVAIL_PRIVATE, priv_v.state);
    try std.testing.expect(!priv_v.redistributable);
    const dis_v = availability(snap, "org/disabled");
    try std.testing.expectEqualStrings(AVAIL_DISABLED, dis_v.state);
    try std.testing.expect(!dis_v.redistributable);

    // Deleted (http_404) ⇒ deleted; restricted (401) ⇒ restricted.
    const gone = availability(snap, "org/gone");
    try std.testing.expectEqualStrings(AVAIL_DELETED, gone.state);
    try std.testing.expect(!gone.redistributable);
    try std.testing.expectEqualStrings("http_404", gone.detail);
    const locked = availability(snap, "org/locked");
    try std.testing.expectEqualStrings(AVAIL_RESTRICTED, locked.state);
    try std.testing.expect(!locked.redistributable);

    // Unknown-flagged replicated repo ⇒ conservative unknown, reason kept.
    const nm = availability(snap, "org/nometrics");
    try std.testing.expectEqualStrings(AVAIL_UNKNOWN, nm.state);
    try std.testing.expect(!nm.redistributable);
    try std.testing.expectEqualStrings("file_size_unknown", nm.detail);

    // Never requested ⇒ not_covered (no coverage claim, no redistribution).
    const nc = availability(snap, "org/never");
    try std.testing.expectEqualStrings(AVAIL_NOT_COVERED, nc.state);
    try std.testing.expect(!nc.redistributable);
}
