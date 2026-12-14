//! p4i.zig — Pay4VerifiableInference v2 commit/reveal interop.
//!
//! Wire format (pinned cross-language against scripts/p4i_ref.py, which
//! shares NO code with this module — hashlib SHA-256 + pure-python BIP-340):
//!
//!   commitment C = SHA256("p4i/v2/commit|" || job_id || pk || salt
//!                         || output_sha256 || logprob_root)
//!   salt         = SHA256("p4i/v2/salt|" || job_id || pk || entropy)
//!                  (recomputed with "|retry" appended if all-zero)
//!   output sha   = SHA256(output_bytes)
//!   logprob root = Merkle over leaves SHA256("p4i/v2/lp-leaf|" || >Iq(idx, milli_nats)),
//!                  nodes SHA256("p4i/v2/lp-node|" || left || right), last node
//!                  duplicated on odd levels; empty -> SHA256("p4i/v2/lp-empty|")
//!   commit env   = BIP-340 over "p4i/v2/commit-env|" || SHA256(canonical body)
//!   reveal env   = BIP-340 over "p4i/v2/reveal-env|" || SHA256(canonical body)
//!   canonical    = JSON objects with keys sorted byte-lexicographically,
//!                  separators (",", ":"), UTF-8 passthrough, control chars
//!                  escaped like python json.dumps (\" \\ \n \r \t \u00xx lower)
//!
//! Mismatch detection: a reveal is checked against the committed commitment by
//! recomputing C from the revealed (salt, output_sha256, logprob_root) — any
//! divergence is a commitment_mismatch verdict, fail-closed, never a silent
//! pass. Signatures are verified over the canonical body rebuilt from parsed
//! fields, so key order/whitespace in the file cannot change what is signed.

const std = @import("std");
const secp = @import("secp.zig");
const json = @import("json.zig");

pub const protocol_version = "p4i/v2";

const commit_domain = "p4i/v2/commit|";
const salt_domain = "p4i/v2/salt|";
const lp_leaf_domain = "p4i/v2/lp-leaf|";
const lp_node_domain = "p4i/v2/lp-node|";
const lp_empty_domain = "p4i/v2/lp-empty|";
const commit_env_tag = "p4i/v2/commit-env|";
const reveal_env_tag = "p4i/v2/reveal-env|";
/// Engine receipt domain (p4i/v2 settle receipts) — carl round records hash
/// their body with this tag so scripts/p4i_ref.py `verify-receipt` verifies
/// them unmodified.
pub const receipt_domain = "p4i/v2/settle-receipt|";

pub const max_job_id_bytes = 128;

pub const Error = error{
    InvalidJobId,
    InvalidHex,
    InvalidNumber,
    MalformedEnvelope,
    OutOfMemory,
};

fn sha256(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

fn hexToBytes(hex: []const u8, out: *[32]u8) Error!void {
    if (hex.len != 64) return error.InvalidHex;
    secp.fromHex(hex, out) catch return error.InvalidHex;
}

pub fn bytesToHex(bytes: []const u8, buf: *[64]u8) void {
    secp.toHex(bytes, buf);
}

fn sigToHex(sig: []const u8, buf: *[128]u8) void {
    secp.toHex(sig, buf);
}

fn hexToSig(hex: []const u8, out: *[64]u8) Error!void {
    if (hex.len != 128) return error.InvalidHex;
    secp.fromHex(hex, out) catch return error.InvalidHex;
}

/// Validate a job id exactly like the reference: strip ASCII whitespace,
/// reject empty / >128 UTF-8 bytes / embedded NUL. Returns the cleaned slice
/// (borrowed from the input).
pub fn validateJobId(job_id: []const u8) Error![]const u8 {
    const ws = " \t\n\r\x0b\x0c";
    var start: usize = 0;
    var end: usize = job_id.len;
    while (start < end and std.mem.indexOfScalar(u8, ws, job_id[start]) != null) start += 1;
    while (end > start and std.mem.indexOfScalar(u8, ws, job_id[end - 1]) != null) end -= 1;
    const cleaned = job_id[start..end];
    if (cleaned.len == 0) return error.InvalidJobId;
    if (cleaned.len > max_job_id_bytes) return error.InvalidJobId;
    if (std.mem.indexOfScalar(u8, cleaned, 0) != null) return error.InvalidJobId;
    return cleaned;
}

/// salt = SHA256(salt_domain || job_id || pk || entropy), with the "|retry"
/// rehash when the first digest is all-zero (matches the reference).
pub fn deriveSalt(job_id: []const u8, pk: [32]u8, entropy: [32]u8) Error![32]u8 {
    const jid = try validateJobId(job_id);
    var pre: std.ArrayList(u8) = .empty;
    defer pre.deinit(std.heap.page_allocator);
    try pre.appendSlice(std.heap.page_allocator, salt_domain);
    try pre.appendSlice(std.heap.page_allocator, jid);
    try pre.appendSlice(std.heap.page_allocator, &pk);
    try pre.appendSlice(std.heap.page_allocator, &entropy);
    var salt = sha256(pre.items);
    if (std.mem.allEqual(u8, &salt, 0)) {
        try pre.appendSlice(std.heap.page_allocator, "|retry");
        salt = sha256(pre.items);
    }
    return salt;
}

pub fn outputSha256(output: []const u8) [32]u8 {
    return sha256(output);
}

/// Merkle root over logprob milli-nat integers, engine-identical packing:
/// leaf = SHA256(lp_leaf_domain || >Iq(index, value)), node =
/// SHA256(lp_node_domain || left || right), odd levels duplicate the last
/// node, empty input -> SHA256(lp_empty_domain).
pub fn logprobRoot(allocator: std.mem.Allocator, milli_nats: []const i64) Error![32]u8 {
    if (milli_nats.len == 0) return sha256(lp_empty_domain);
    var level: std.ArrayList([32]u8) = .empty;
    defer level.deinit(allocator);
    var pack: [12]u8 = undefined;
    for (milli_nats, 0..) |v, i| {
        std.mem.writeInt(u32, pack[0..4], @intCast(i), .big);
        std.mem.writeInt(i64, pack[4..12], v, .big);
        var pre: std.ArrayList(u8) = .empty;
        defer pre.deinit(allocator);
        try pre.appendSlice(allocator, lp_leaf_domain);
        try pre.appendSlice(allocator, &pack);
        try level.append(allocator, sha256(pre.items));
    }
    while (level.items.len > 1) {
        var nxt: std.ArrayList([32]u8) = .empty;
        var i: usize = 0;
        while (i < level.items.len) : (i += 2) {
            const left = level.items[i];
            const right = if (i + 1 < level.items.len) level.items[i + 1] else left;
            var pre: std.ArrayList(u8) = .empty;
            defer pre.deinit(allocator);
            try pre.appendSlice(allocator, lp_node_domain);
            try pre.appendSlice(allocator, &left);
            try pre.appendSlice(allocator, &right);
            try nxt.append(allocator, sha256(pre.items));
        }
        var old = level;
        level = nxt;
        old.deinit(allocator);
    }
    return level.items[0];
}

pub fn computeCommitment(job_id: []const u8, pk: [32]u8, salt: [32]u8, out_sha: [32]u8, lp_root: [32]u8) Error![32]u8 {
    const jid = try validateJobId(job_id);
    var pre: std.ArrayList(u8) = .empty;
    defer pre.deinit(std.heap.page_allocator);
    try pre.appendSlice(std.heap.page_allocator, commit_domain);
    try pre.appendSlice(std.heap.page_allocator, jid);
    try pre.appendSlice(std.heap.page_allocator, &pk);
    try pre.appendSlice(std.heap.page_allocator, &salt);
    try pre.appendSlice(std.heap.page_allocator, &out_sha);
    try pre.appendSlice(std.heap.page_allocator, &lp_root);
    return sha256(pre.items);
}

// ---------------------------------------------------------------- canonical JSON

/// Escape a string like python json.dumps(ensure_ascii=False): \" \\ and
/// \n \r \t short escapes, other control bytes as lowercase \u00xx, UTF-8
/// passthrough. Output is allocated.
fn escapeJsonString(allocator: std.mem.Allocator, s: []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    for (s) |c| {
        switch (c) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            else => {
                if (c < 0x20) {
                    switch (c) {
                        '\n' => try out.appendSlice(allocator, "\\n"),
                        '\r' => try out.appendSlice(allocator, "\\r"),
                        '\t' => try out.appendSlice(allocator, "\\t"),
                        else => {
                            const hexd = "0123456789abcdef";
                            try out.appendSlice(allocator, "\\u00");
                            try out.append(allocator, hexd[c >> 4]);
                            try out.append(allocator, hexd[c & 0xf]);
                        },
                    }
                } else try out.append(allocator, c);
            },
        }
    }
    return out.toOwnedSlice(allocator);
}

const Kv = struct { key: []const u8, val: []const u8 };

/// Join pre-sorted key/value pairs into python-canonical JSON object bytes.
/// `val` must already carry its own quotes for strings.
fn canonicalObject(allocator: std.mem.Allocator, kvs: []const Kv) Error![]u8 {
    for (kvs, 0..) |kv, i| {
        if (i > 0 and std.mem.order(u8, kvs[i - 1].key, kv.key) != .lt) return error.MalformedEnvelope;
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.append(allocator, '{');
    for (kvs, 0..) |kv, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, "\"");
        try out.appendSlice(allocator, kv.key);
        try out.appendSlice(allocator, "\":");
        try out.appendSlice(allocator, kv.val);
    }
    try out.append(allocator, '}');
    return out.toOwnedSlice(allocator);
}

fn quoted(allocator: std.mem.Allocator, s: []const u8) Error![]u8 {
    const esc = try escapeJsonString(allocator, s);
    defer allocator.free(esc);
    return std.fmt.allocPrint(allocator, "\"{s}\"", .{esc});
}

fn dec(allocator: std.mem.Allocator, v: u64) Error![]u8 {
    return std.fmt.allocPrint(allocator, "{d}", .{v});
}

fn hexStr(allocator: std.mem.Allocator, bytes: [32]u8) Error![]u8 {
    var h: [64]u8 = undefined;
    bytesToHex(&bytes, &h);
    return std.fmt.allocPrint(allocator, "\"{s}\"", .{&h});
}

// ---------------------------------------------------------------- envelopes

pub const CommitFields = struct {
    job_id: []const u8,
    pubkey: [32]u8,
    commitment: [32]u8,
    bond_sats: u64,
    block_height: u64,
};

pub const RevealFields = struct {
    job_id: []const u8,
    pubkey: [32]u8,
    salt: [32]u8,
    output_sha256: [32]u8,
    logprob_root: [32]u8,
    block_height: u64,
};

pub const SignedCommit = struct { fields: CommitFields, signature: [64]u8 };
pub const SignedReveal = struct { fields: RevealFields, signature: [64]u8 };

/// Canonical commit body bytes (python-canonical JSON of the 7 engine keys).
pub fn commitBodyCanonical(allocator: std.mem.Allocator, f: CommitFields) Error![]u8 {
    const jid_q = try quoted(allocator, try validateJobId(f.job_id));
    defer allocator.free(jid_q);
    const pk_q = try hexStr(allocator, f.pubkey);
    defer allocator.free(pk_q);
    const cm_q = try hexStr(allocator, f.commitment);
    defer allocator.free(cm_q);
    const bond = try dec(allocator, f.bond_sats);
    defer allocator.free(bond);
    const height = try dec(allocator, f.block_height);
    defer allocator.free(height);
    const v_q = try quoted(allocator, protocol_version);
    defer allocator.free(v_q);
    const op_q = try quoted(allocator, "commit");
    defer allocator.free(op_q);
    // keys sorted: block_height, bond_sats, commitment, job_id, op, pubkey, v
    return canonicalObject(allocator, &.{
        .{ .key = "block_height", .val = height },
        .{ .key = "bond_sats", .val = bond },
        .{ .key = "commitment", .val = cm_q },
        .{ .key = "job_id", .val = jid_q },
        .{ .key = "op", .val = op_q },
        .{ .key = "pubkey", .val = pk_q },
        .{ .key = "v", .val = v_q },
    });
}

pub fn revealBodyCanonical(allocator: std.mem.Allocator, f: RevealFields) Error![]u8 {
    const jid_q = try quoted(allocator, try validateJobId(f.job_id));
    defer allocator.free(jid_q);
    const pk_q = try hexStr(allocator, f.pubkey);
    defer allocator.free(pk_q);
    const salt_q = try hexStr(allocator, f.salt);
    defer allocator.free(salt_q);
    const out_q = try hexStr(allocator, f.output_sha256);
    defer allocator.free(out_q);
    const lp_q = try hexStr(allocator, f.logprob_root);
    defer allocator.free(lp_q);
    const height = try dec(allocator, f.block_height);
    defer allocator.free(height);
    const v_q = try quoted(allocator, protocol_version);
    defer allocator.free(v_q);
    const op_q = try quoted(allocator, "reveal");
    defer allocator.free(op_q);
    // keys sorted: block_height, job_id, logprob_root, op, output_sha256, pubkey, salt, v
    return canonicalObject(allocator, &.{
        .{ .key = "block_height", .val = height },
        .{ .key = "job_id", .val = jid_q },
        .{ .key = "logprob_root", .val = lp_q },
        .{ .key = "op", .val = op_q },
        .{ .key = "output_sha256", .val = out_q },
        .{ .key = "pubkey", .val = pk_q },
        .{ .key = "salt", .val = salt_q },
        .{ .key = "v", .val = v_q },
    });
}

/// Signing message = env tag bytes || SHA256(canonical body) (50 bytes).
pub fn commitSigningMsg(body: []const u8) [50]u8 {
    var msg: [50]u8 = undefined;
    @memcpy(msg[0..commit_env_tag.len], commit_env_tag);
    const h = sha256(body);
    @memcpy(msg[commit_env_tag.len..], &h);
    return msg;
}

pub fn revealSigningMsg(body: []const u8) [50]u8 {
    var msg: [50]u8 = undefined;
    @memcpy(msg[0..reveal_env_tag.len], reveal_env_tag);
    const h = sha256(body);
    @memcpy(msg[reveal_env_tag.len..], &h);
    return msg;
}

/// Sign a commit envelope with BIP-340. `aux` defaults to 32 zero bytes —
/// the reference default — so signatures are deterministic and byte-identical
/// across implementations.
pub fn signCommitEnvelope(sk: secp.SecretKey, f: CommitFields, allocator: std.mem.Allocator, aux: [32]u8) Error!SignedCommit {
    const body = try commitBodyCanonical(allocator, f);
    defer allocator.free(body);
    const msg = commitSigningMsg(body);
    const sig = secp.signMsg(sk, &msg, aux) catch return error.MalformedEnvelope;
    return .{ .fields = f, .signature = sig };
}

pub fn signRevealEnvelope(sk: secp.SecretKey, f: RevealFields, allocator: std.mem.Allocator, aux: [32]u8) Error!SignedReveal {
    const body = try revealBodyCanonical(allocator, f);
    defer allocator.free(body);
    const msg = revealSigningMsg(body);
    const sig = secp.signMsg(sk, &msg, aux) catch return error.MalformedEnvelope;
    return .{ .fields = f, .signature = sig };
}

// ---------------------------------------------------------------- envelope wire JSON

/// Render a signed commit envelope as JSON (worker-side output / file).
/// `salt` is NOT part of the signed canonical body — it rides along as a wire
/// field so `p4i-reveal-sign --commit-in` can pick it back up without the
/// worker re-typing it. Verifiers (zig + python) sign over the exact per-op
/// key set and ignore extra wire fields.
pub fn renderCommitEnvelope(allocator: std.mem.Allocator, sc: SignedCommit, salt: [32]u8) Error![]u8 {
    const jid_q = try quoted(allocator, sc.fields.job_id);
    defer allocator.free(jid_q);
    var pk_buf: [64]u8 = undefined;
    bytesToHex(&sc.fields.pubkey, &pk_buf);
    var cm_buf: [64]u8 = undefined;
    bytesToHex(&sc.fields.commitment, &cm_buf);
    var salt_buf: [64]u8 = undefined;
    bytesToHex(&salt, &salt_buf);
    var sig_buf: [128]u8 = undefined;
    sigToHex(&sc.signature, &sig_buf);
    return std.fmt.allocPrint(allocator, "{{\"v\":\"{s}\",\"op\":\"commit\",\"job_id\":{s},\"pubkey\":\"{s}\",\"commitment\":\"{s}\",\"salt\":\"{s}\",\"bond_sats\":{d},\"block_height\":{d},\"signature\":\"{s}\"}}", .{ protocol_version, jid_q, &pk_buf, &cm_buf, &salt_buf, sc.fields.bond_sats, sc.fields.block_height, &sig_buf });
}

pub fn renderRevealEnvelope(allocator: std.mem.Allocator, sr: SignedReveal) Error![]u8 {
    const jid_q = try quoted(allocator, sr.fields.job_id);
    defer allocator.free(jid_q);
    var pk_buf: [64]u8 = undefined;
    bytesToHex(&sr.fields.pubkey, &pk_buf);
    var salt_buf: [64]u8 = undefined;
    bytesToHex(&sr.fields.salt, &salt_buf);
    var out_buf: [64]u8 = undefined;
    bytesToHex(&sr.fields.output_sha256, &out_buf);
    var lp_buf: [64]u8 = undefined;
    bytesToHex(&sr.fields.logprob_root, &lp_buf);
    var sig_buf: [128]u8 = undefined;
    sigToHex(&sr.signature, &sig_buf);
    return std.fmt.allocPrint(allocator, "{{\"v\":\"{s}\",\"op\":\"reveal\",\"job_id\":{s},\"pubkey\":\"{s}\",\"salt\":\"{s}\",\"output_sha256\":\"{s}\",\"logprob_root\":\"{s}\",\"block_height\":{d},\"signature\":\"{s}\"}}", .{ protocol_version, jid_q, &pk_buf, &salt_buf, &out_buf, &lp_buf, sr.fields.block_height, &sig_buf });
}

pub const VerifyReason = enum {
    ok,
    bad_signature,
    malformed,
    op_mismatch,
    version_mismatch,
};

pub const VerifyOutcome = struct {
    reason: VerifyReason,
    pubkey: [32]u8 = [_]u8{0} ** 32,
};

fn parseU64Text(text: []const u8) Error!u64 {
    // strict decimal integer only (python json ints render without . / e)
    if (text.len == 0) return error.InvalidNumber;
    for (text) |c| {
        if (c < '0' or c > '9') return error.InvalidNumber;
    }
    return std.fmt.parseInt(u64, text, 10) catch error.InvalidNumber;
}

fn verifyEnvelopeJson(allocator: std.mem.Allocator, text: []const u8, want_op: []const u8) VerifyOutcome {
    const parsed = json.parse(allocator, text) catch return .{ .reason = .malformed };
    defer parsed.deinit(allocator);
    const op = parsed.get("op") orelse return .{ .reason = .malformed };
    const op_s = op.asString() orelse return .{ .reason = .malformed };
    if (!std.mem.eql(u8, op_s, want_op)) return .{ .reason = .op_mismatch };
    const v = parsed.get("v") orelse return .{ .reason = .malformed };
    const v_s = v.asString() orelse return .{ .reason = .malformed };
    if (!std.mem.eql(u8, v_s, protocol_version)) return .{ .reason = .version_mismatch };

    const jid = parsed.get("job_id") orelse return .{ .reason = .malformed };
    const jid_s = jid.asString() orelse return .{ .reason = .malformed };
    const pk_hex = parsed.get("pubkey") orelse return .{ .reason = .malformed };
    const pk_s = pk_hex.asString() orelse return .{ .reason = .malformed };
    const sig_hex = parsed.get("signature") orelse return .{ .reason = .malformed };
    const sig_s = sig_hex.asString() orelse return .{ .reason = .malformed };
    var pk: [32]u8 = undefined;
    hexToBytes(pk_s, &pk) catch return .{ .reason = .malformed };
    var sig: [64]u8 = undefined;
    hexToSig(sig_s, &sig) catch return .{ .reason = .malformed };

    if (std.mem.eql(u8, want_op, "commit")) {
        const cm_hex = parsed.get("commitment") orelse return .{ .reason = .malformed };
        const cm_s = cm_hex.asString() orelse return .{ .reason = .malformed };
        const bond_t = parsed.get("bond_sats") orelse return .{ .reason = .malformed };
        const bond_n = bond_t.asNumberText() orelse return .{ .reason = .malformed };
        const h_t = parsed.get("block_height") orelse return .{ .reason = .malformed };
        const h_n = h_t.asNumberText() orelse return .{ .reason = .malformed };
        var commitment: [32]u8 = undefined;
        hexToBytes(cm_s, &commitment) catch return .{ .reason = .malformed };
        const bond = parseU64Text(bond_n) catch return .{ .reason = .malformed };
        const height = parseU64Text(h_n) catch return .{ .reason = .malformed };
        const body = commitBodyCanonical(allocator, .{
            .job_id = jid_s,
            .pubkey = pk,
            .commitment = commitment,
            .bond_sats = bond,
            .block_height = height,
        }) catch return .{ .reason = .malformed };
        defer allocator.free(body);
        const msg = commitSigningMsg(body);
        if (!secp.verify(sig, &msg, pk)) return .{ .reason = .bad_signature, .pubkey = pk };
        return .{ .reason = .ok, .pubkey = pk };
    }

    // reveal
    const salt_hex = parsed.get("salt") orelse return .{ .reason = .malformed };
    const salt_s = salt_hex.asString() orelse return .{ .reason = .malformed };
    const out_hex = parsed.get("output_sha256") orelse return .{ .reason = .malformed };
    const out_s = out_hex.asString() orelse return .{ .reason = .malformed };
    const lp_hex = parsed.get("logprob_root") orelse return .{ .reason = .malformed };
    const lp_s = lp_hex.asString() orelse return .{ .reason = .malformed };
    const h_t = parsed.get("block_height") orelse return .{ .reason = .malformed };
    const h_n = h_t.asNumberText() orelse return .{ .reason = .malformed };
    var salt: [32]u8 = undefined;
    hexToBytes(salt_s, &salt) catch return .{ .reason = .malformed };
    var out_sha: [32]u8 = undefined;
    hexToBytes(out_s, &out_sha) catch return .{ .reason = .malformed };
    var lp: [32]u8 = undefined;
    hexToBytes(lp_s, &lp) catch return .{ .reason = .malformed };
    const height = parseU64Text(h_n) catch return .{ .reason = .malformed };
    const body = revealBodyCanonical(allocator, .{
        .job_id = jid_s,
        .pubkey = pk,
        .salt = salt,
        .output_sha256 = out_sha,
        .logprob_root = lp,
        .block_height = height,
    }) catch return .{ .reason = .malformed };
    defer allocator.free(body);
    const msg = revealSigningMsg(body);
    if (!secp.verify(sig, &msg, pk)) return .{ .reason = .bad_signature, .pubkey = pk };
    return .{ .reason = .ok, .pubkey = pk };
}

pub fn verifyCommitEnvelope(allocator: std.mem.Allocator, text: []const u8) VerifyOutcome {
    return verifyEnvelopeJson(allocator, text, "commit");
}

pub fn verifyRevealEnvelope(allocator: std.mem.Allocator, text: []const u8) VerifyOutcome {
    return verifyEnvelopeJson(allocator, text, "reveal");
}

// ---------------------------------------------------------------- mismatch detection

/// Recompute the commitment from revealed fields; `matches` false means the
/// reveal does not open to the committed commitment (fail-closed verdict).
pub fn checkRevealOpensCommitment(
    job_id: []const u8,
    pk: [32]u8,
    committed: [32]u8,
    salt: [32]u8,
    out_sha: [32]u8,
    lp_root: [32]u8,
) Error!bool {
    const recomputed = try computeCommitment(job_id, pk, salt, out_sha, lp_root);
    return std.mem.eql(u8, &recomputed, &committed);
}

// ---------------------------------------------------------------- round record

pub const RoundVerdict = enum {
    matched,
    commitment_mismatch,
    bad_commit_signature,
    bad_reveal_signature,
    bad_receipt_hash,
    malformed,
};

pub const RoundRecord = struct {
    protocol: []const u8 = protocol_version,
    job_id: []const u8,
    model: []const u8,
    worker_pk: [32]u8,
    commitment: [32]u8,
    salt: [32]u8,
    output_sha256: [32]u8,
    logprob_root: [32]u8,
    output_len: u64,
    logprob_count: u64,
    bond_sats: u64,
    commit_height: u64,
    reveal_height: u64,
    commit_sig: [64]u8,
    reveal_sig: [64]u8,
    verdict: []const u8,
    receipt_sha256: [32]u8,
};

fn recordBodyKvs(allocator: std.mem.Allocator, r: RoundRecord) Error![]Kv {
    const jid_q = try quoted(allocator, try validateJobId(r.job_id));
    const model_q = try quoted(allocator, r.model);
    const verdict_q = try quoted(allocator, r.verdict);
    var pk_buf: [64]u8 = undefined;
    bytesToHex(&r.worker_pk, &pk_buf);
    var cm_buf: [64]u8 = undefined;
    bytesToHex(&r.commitment, &cm_buf);
    var salt_buf: [64]u8 = undefined;
    bytesToHex(&r.salt, &salt_buf);
    var out_buf: [64]u8 = undefined;
    bytesToHex(&r.output_sha256, &out_buf);
    var lp_buf: [64]u8 = undefined;
    bytesToHex(&r.logprob_root, &lp_buf);
    var csig_buf: [128]u8 = undefined;
    sigToHex(&r.commit_sig, &csig_buf);
    var rsig_buf: [128]u8 = undefined;
    sigToHex(&r.reveal_sig, &rsig_buf);
    // all values are allocator-owned; caller frees each .val
    // keys sorted byte-lexicographic: bond_sats, commit_height, commit_sig,
    // commitment, job_id, logprob_count, logprob_root, model, output_len,
    // output_sha256, protocol, reveal_height, reveal_sig, salt, verdict,
    // worker_pk  (receipt_sha256 inserted by renderRoundRecord)
    const kvs = allocator.alloc(Kv, 16) catch return error.OutOfMemory;
    errdefer allocator.free(kvs);
    kvs[0] = .{ .key = "bond_sats", .val = try dec(allocator, r.bond_sats) };
    kvs[1] = .{ .key = "commit_height", .val = try dec(allocator, r.commit_height) };
    kvs[2] = .{ .key = "commit_sig", .val = try std.fmt.allocPrint(allocator, "\"{s}\"", .{&csig_buf}) };
    kvs[3] = .{ .key = "commitment", .val = try std.fmt.allocPrint(allocator, "\"{s}\"", .{&cm_buf}) };
    kvs[4] = .{ .key = "job_id", .val = jid_q };
    kvs[5] = .{ .key = "logprob_count", .val = try dec(allocator, r.logprob_count) };
    kvs[6] = .{ .key = "logprob_root", .val = try std.fmt.allocPrint(allocator, "\"{s}\"", .{&lp_buf}) };
    kvs[7] = .{ .key = "model", .val = model_q };
    kvs[8] = .{ .key = "output_len", .val = try dec(allocator, r.output_len) };
    kvs[9] = .{ .key = "output_sha256", .val = try std.fmt.allocPrint(allocator, "\"{s}\"", .{&out_buf}) };
    kvs[10] = .{ .key = "protocol", .val = try quoted(allocator, r.protocol) };
    kvs[11] = .{ .key = "reveal_height", .val = try dec(allocator, r.reveal_height) };
    kvs[12] = .{ .key = "reveal_sig", .val = try std.fmt.allocPrint(allocator, "\"{s}\"", .{&rsig_buf}) };
    kvs[13] = .{ .key = "salt", .val = try std.fmt.allocPrint(allocator, "\"{s}\"", .{&salt_buf}) };
    kvs[14] = .{ .key = "verdict", .val = verdict_q };
    kvs[15] = .{ .key = "worker_pk", .val = try std.fmt.allocPrint(allocator, "\"{s}\"", .{&pk_buf}) };
    return kvs;
}

/// Canonical body (receipt_sha256 excluded) — the receipt hash input.
pub fn recordBodyCanonical(allocator: std.mem.Allocator, r: RoundRecord) Error![]u8 {
    const kvs = try recordBodyKvs(allocator, r);
    defer {
        for (kvs) |kv| allocator.free(kv.val);
        allocator.free(kvs);
    }
    return canonicalObject(allocator, kvs);
}

pub fn receiptHash(body: []const u8) [32]u8 {
    var pre: std.ArrayList(u8) = .empty;
    defer pre.deinit(std.heap.page_allocator);
    pre.appendSlice(std.heap.page_allocator, receipt_domain) catch @panic("oom");
    pre.appendSlice(std.heap.page_allocator, body) catch @panic("oom");
    return sha256(pre.items);
}

/// Full record JSON including receipt_sha256 (sorted position kept).
pub fn renderRoundRecord(allocator: std.mem.Allocator, r: RoundRecord) Error![]u8 {
    const body = try recordBodyCanonical(allocator, r);
    defer allocator.free(body);
    var rec = r;
    rec.receipt_sha256 = receiptHash(body);
    const kvs = try recordBodyKvs(allocator, rec);
    defer {
        for (kvs) |kv| allocator.free(kv.val);
        allocator.free(kvs);
    }
    // insert receipt_sha256 in sorted position (between protocol and reveal_height)
    var rh: [64]u8 = undefined;
    bytesToHex(&rec.receipt_sha256, &rh);
    const rv = try std.fmt.allocPrint(allocator, "\"{s}\"", .{&rh});
    defer allocator.free(rv);
    const with_receipt = allocator.alloc(Kv, kvs.len + 1) catch return error.OutOfMemory;
    defer allocator.free(with_receipt);
    var wi: usize = 0;
    var inserted = false;
    for (kvs) |kv| {
        if (!inserted and std.mem.order(u8, kv.key, "receipt_sha256") == .gt) {
            with_receipt[wi] = .{ .key = "receipt_sha256", .val = rv };
            wi += 1;
            inserted = true;
        }
        with_receipt[wi] = kv;
        wi += 1;
    }
    if (!inserted) {
        with_receipt[wi] = .{ .key = "receipt_sha256", .val = rv };
        wi += 1;
    }
    return canonicalObject(allocator, with_receipt);
}

fn hexField(parsed: json.Value, key: []const u8, out: *[32]u8) Error!void {
    const v = parsed.get(key) orelse return error.MalformedEnvelope;
    try hexToBytes(v.asString() orelse return error.MalformedEnvelope, out);
}

fn hexField64(parsed: json.Value, key: []const u8, out: *[64]u8) Error!void {
    const v = parsed.get(key) orelse return error.MalformedEnvelope;
    try hexToSig(v.asString() orelse return error.MalformedEnvelope, out);
}

fn strField(parsed: json.Value, key: []const u8) Error![]const u8 {
    const v = parsed.get(key) orelse return error.MalformedEnvelope;
    return v.asString() orelse error.MalformedEnvelope;
}

fn numField(parsed: json.Value, key: []const u8) Error!u64 {
    const v = parsed.get(key) orelse return error.MalformedEnvelope;
    return parseU64Text(v.asNumberText() orelse return error.MalformedEnvelope);
}

/// Verifier side: recompute the commitment, verify both envelope signatures
/// (rebuilt from record fields), and re-derive the receipt hash. Fail-closed:
/// any defect yields a distinct verdict, never a silent pass.
pub fn verifyRoundRecord(allocator: std.mem.Allocator, text: []const u8) RoundVerdict {
    const parsed = json.parse(allocator, text) catch return .malformed;
    defer parsed.deinit(allocator);

    var r: RoundRecord = .{
        .job_id = "",
        .model = "",
        .worker_pk = undefined,
        .commitment = undefined,
        .salt = undefined,
        .output_sha256 = undefined,
        .logprob_root = undefined,
        .output_len = 0,
        .logprob_count = 0,
        .bond_sats = 0,
        .commit_height = 0,
        .reveal_height = 0,
        .commit_sig = undefined,
        .reveal_sig = undefined,
        .verdict = "",
        .receipt_sha256 = undefined,
    };
    r.protocol = strField(parsed, "protocol") catch return .malformed;
    r.job_id = strField(parsed, "job_id") catch return .malformed;
    r.model = strField(parsed, "model") catch return .malformed;
    hexField(parsed, "worker_pk", &r.worker_pk) catch return .malformed;
    hexField(parsed, "commitment", &r.commitment) catch return .malformed;
    hexField(parsed, "salt", &r.salt) catch return .malformed;
    hexField(parsed, "output_sha256", &r.output_sha256) catch return .malformed;
    hexField(parsed, "logprob_root", &r.logprob_root) catch return .malformed;
    r.output_len = numField(parsed, "output_len") catch return .malformed;
    r.logprob_count = numField(parsed, "logprob_count") catch return .malformed;
    r.bond_sats = numField(parsed, "bond_sats") catch return .malformed;
    r.commit_height = numField(parsed, "commit_height") catch return .malformed;
    r.reveal_height = numField(parsed, "reveal_height") catch return .malformed;
    hexField64(parsed, "commit_sig", &r.commit_sig) catch return .malformed;
    hexField64(parsed, "reveal_sig", &r.reveal_sig) catch return .malformed;
    r.verdict = strField(parsed, "verdict") catch return .malformed;
    hexField(parsed, "receipt_sha256", &r.receipt_sha256) catch return .malformed;
    _ = validateJobId(r.job_id) catch return .malformed;

    // 1. commitment recompute (semantic core — mismatch detection)
    const matches = checkRevealOpensCommitment(
        r.job_id,
        r.worker_pk,
        r.commitment,
        r.salt,
        r.output_sha256,
        r.logprob_root,
    ) catch return .malformed;
    if (!matches) return .commitment_mismatch;

    // 2. commit envelope signature
    const commit_body = commitBodyCanonical(allocator, .{
        .job_id = r.job_id,
        .pubkey = r.worker_pk,
        .commitment = r.commitment,
        .bond_sats = r.bond_sats,
        .block_height = r.commit_height,
    }) catch return .malformed;
    defer allocator.free(commit_body);
    const commit_msg = commitSigningMsg(commit_body);
    if (!secp.verify(r.commit_sig, &commit_msg, r.worker_pk)) return .bad_commit_signature;

    // 3. reveal envelope signature
    const reveal_body = revealBodyCanonical(allocator, .{
        .job_id = r.job_id,
        .pubkey = r.worker_pk,
        .salt = r.salt,
        .output_sha256 = r.output_sha256,
        .logprob_root = r.logprob_root,
        .block_height = r.reveal_height,
    }) catch return .malformed;
    defer allocator.free(reveal_body);
    const reveal_msg = revealSigningMsg(reveal_body);
    if (!secp.verify(r.reveal_sig, &reveal_msg, r.worker_pk)) return .bad_reveal_signature;

    // 4. receipt hash over the canonical body (receipt_sha256 excluded)
    const body = recordBodyCanonical(allocator, r) catch return .malformed;
    defer allocator.free(body);
    const expected = receiptHash(body);
    if (!std.mem.eql(u8, &expected, &r.receipt_sha256)) return .bad_receipt_hash;

    return .matched;
}

/// Stage 3 line 47: the replay-verified badge is earned ONLY by a matched p4i
/// round; every mismatch verdict earns nothing. The badge gate is the verdict
/// itself — never an aggregate, never a silent pass, no verified-only release
/// on top of a mismatched round.
pub fn earnsReplayBadge(v: RoundVerdict) bool {
    return v == .matched;
}
// ================================================================ tests
// Vectors pinned from scripts/p4i_ref.py `vectors` (python hashlib + pure-python
// BIP-340 — no shared code with this module).

const vec_job_id = "carl-p4i-interop-vector-job-0001";
const vec_sk_a = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const vec_sk_b = "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60";
const vec_pk_a = "84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0";
const vec_pk_b = "7c3f0429768437a942f1818ef1616c609b7a6d8a8dd245e179c8c0838e7d169d";
const vec_entropy = "0707070707070707070707070707070707070707070707070707070707070707";
const vec_output = "6361726c2070346920696e7465726f7020766563746f72206f757470757420e280942075746638206f6b";
const vec_salt = "302a0fa244f9021fa5c2c5e2b994203d0c82cb404267787ebca39240d6fd7056";
const vec_out_sha = "cbf3338642d9a672f037619d2bac3b3f08bc2916aede8ab09e9131e0ad8146f6";
const vec_lp_root = "431c1d941eb1e55d129fa2138e15f8235e170468c2bdc11d873b66f0ae765652";
const vec_commitment = "8928faddb895c6356a1bb30d66e80294a645cb31ac7d144edbee74f8d62e68b5";
const vec_commit_msg = "7034692f76322f636f6d6d69742d656e767c24c63da8145221d05dfc1f248783a48aa5d149949d18437d27ffbf3098d507a8";
const vec_commit_sig = "0ab120404ed3663b9c77992ca9faf6711c82340553c591f3201626657b2878653e11d19cf24bfe26ad73ecd7038a5214a6be1834246bc4d05b7b04e039d9bad8";
const vec_reveal_msg = "7034692f76322f72657665616c2d656e767c40268f05f889ec04265ae128b2dcdf4a747e83c6d9ef32fb2abfcbbe60e2f3d5";
const vec_reveal_sig = "bcfea193373f400e538fe5f1437ed946ffbfee7ab4818b262b0a8880c00400ff572b9158852458f548a51410132b0d31e4a6badc839b39537492a4ef76e053ba";
const vec_empty_lp = "1ab906dde79321284484089fc8c9cad39d8f12464277c43e7f98ca09558c68b8";
const vec_commit_body = "{\"block_height\":850000,\"bond_sats\":100000,\"commitment\":\"8928faddb895c6356a1bb30d66e80294a645cb31ac7d144edbee74f8d62e68b5\",\"job_id\":\"carl-p4i-interop-vector-job-0001\",\"op\":\"commit\",\"pubkey\":\"84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0\",\"v\":\"p4i/v2\"}";
const vec_reveal_body = "{\"block_height\":850010,\"job_id\":\"carl-p4i-interop-vector-job-0001\",\"logprob_root\":\"431c1d941eb1e55d129fa2138e15f8235e170468c2bdc11d873b66f0ae765652\",\"op\":\"reveal\",\"output_sha256\":\"cbf3338642d9a672f037619d2bac3b3f08bc2916aede8ab09e9131e0ad8146f6\",\"pubkey\":\"84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0\",\"salt\":\"302a0fa244f9021fa5c2c5e2b994203d0c82cb404267787ebca39240d6fd7056\",\"v\":\"p4i/v2\"}";
// escaping vector: job_id 'q"ui\job\x01id' (python-computed canonical body)
const esc_job_id = "q\"ui\\job\x01id";
const esc_commit_body = "{\"block_height\":2,\"bond_sats\":1,\"commitment\":\"8928faddb895c6356a1bb30d66e80294a645cb31ac7d144edbee74f8d62e68b5\",\"job_id\":\"q\\\"ui\\\\job\\u0001id\",\"op\":\"commit\",\"pubkey\":\"84bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0\",\"v\":\"p4i/v2\"}";
const esc_commit_msg = "7034692f76322f636f6d6d69742d656e767c9f8437b5923110e8cf946970bcbf3fc4916ea4ad06615f2c85b11ba43b53fcf6";

fn hex32(s: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    secp.fromHex(s, &out) catch @panic("bad pinned vector");
    return out;
}

fn hex64(s: []const u8) [64]u8 {
    var out: [64]u8 = undefined;
    secp.fromHex(s, &out) catch @panic("bad pinned vector");
    return out;
}

fn hexMsg(s: []const u8) [50]u8 {
    var out: [50]u8 = undefined;
    secp.fromHex(s, &out) catch @panic("bad pinned vector");
    return out;
}

fn hexSlice(s: []const u8, buf: []u8) void {
    secp.fromHex(s, buf) catch @panic("bad pinned vector");
}

test "p4i cross-language vectors: pubkey derivation + salt + output sha + logprob root + commitment" {
    const sk_a = hex32(vec_sk_a);
    const sk_b = hex32(vec_sk_b);
    const pk_a = try secp.publicKeyFromSecret(sk_a);
    const pk_b = try secp.publicKeyFromSecret(sk_b);
    try std.testing.expectEqualSlices(u8, &hex32(vec_pk_a), &pk_a);
    try std.testing.expectEqualSlices(u8, &hex32(vec_pk_b), &pk_b);

    const entropy = hex32(vec_entropy);
    const salt = try deriveSalt(vec_job_id, pk_a, entropy);
    try std.testing.expectEqualSlices(u8, &hex32(vec_salt), &salt);

    var output: [42]u8 = undefined; // python vector output is 42 bytes
    hexSlice(vec_output, &output);
    const out_sha = outputSha256(&output);
    try std.testing.expectEqualSlices(u8, &hex32(vec_out_sha), &out_sha);

    const lp = try logprobRoot(std.testing.allocator, &.{ -1234, 0, 5678, -90, 42 });
    try std.testing.expectEqualSlices(u8, &hex32(vec_lp_root), &lp);

    const lp_empty = try logprobRoot(std.testing.allocator, &.{});
    try std.testing.expectEqualSlices(u8, &hex32(vec_empty_lp), &lp_empty);

    const commitment = try computeCommitment(vec_job_id, pk_a, salt, out_sha, lp);
    try std.testing.expectEqualSlices(u8, &hex32(vec_commitment), &commitment);
}

test "p4i cross-language vectors: canonical bodies + signing messages" {
    const pk_a = hex32(vec_pk_a);
    const salt = hex32(vec_salt);
    const out_sha = hex32(vec_out_sha);
    const lp = hex32(vec_lp_root);
    const commitment = hex32(vec_commitment);

    const cbody = try commitBodyCanonical(std.testing.allocator, .{
        .job_id = vec_job_id,
        .pubkey = pk_a,
        .commitment = commitment,
        .bond_sats = 100000,
        .block_height = 850000,
    });
    defer std.testing.allocator.free(cbody);
    try std.testing.expectEqualStrings(vec_commit_body, cbody);

    const rbody = try revealBodyCanonical(std.testing.allocator, .{
        .job_id = vec_job_id,
        .pubkey = pk_a,
        .salt = salt,
        .output_sha256 = out_sha,
        .logprob_root = lp,
        .block_height = 850010,
    });
    defer std.testing.allocator.free(rbody);
    try std.testing.expectEqualStrings(vec_reveal_body, rbody);

    const cmsg = commitSigningMsg(cbody);
    try std.testing.expectEqualSlices(u8, &hexMsg(vec_commit_msg), &cmsg);
    const rmsg = revealSigningMsg(rbody);
    try std.testing.expectEqualSlices(u8, &hexMsg(vec_reveal_msg), &rmsg);
}

test "p4i cross-language vectors: BIP-340 envelope signatures (aux=zeros)" {
    const sk_a = hex32(vec_sk_a);
    const pk_a = hex32(vec_pk_a);
    const salt = hex32(vec_salt);
    const out_sha = hex32(vec_out_sha);
    const lp = hex32(vec_lp_root);
    const commitment = hex32(vec_commitment);

    const cf: CommitFields = .{
        .job_id = vec_job_id,
        .pubkey = pk_a,
        .commitment = commitment,
        .bond_sats = 100000,
        .block_height = 850000,
    };
    const sc = try signCommitEnvelope(sk_a, cf, std.testing.allocator, secp.aux_zero);
    try std.testing.expectEqualSlices(u8, &hex64(vec_commit_sig), &sc.signature);

    const rf: RevealFields = .{
        .job_id = vec_job_id,
        .pubkey = pk_a,
        .salt = salt,
        .output_sha256 = out_sha,
        .logprob_root = lp,
        .block_height = 850010,
    };
    const sr = try signRevealEnvelope(sk_a, rf, std.testing.allocator, secp.aux_zero);
    try std.testing.expectEqualSlices(u8, &hex64(vec_reveal_sig), &sr.signature);

    // signatures verify over the pinned signing messages
    try std.testing.expect(secp.verify(sc.signature, &hexMsg(vec_commit_msg), pk_a));
    try std.testing.expect(secp.verify(sr.signature, &hexMsg(vec_reveal_msg), pk_a));
    // one-bit tamper fails
    var bad = sc.signature;
    bad[0] ^= 1;
    try std.testing.expect(!secp.verify(bad, &hexMsg(vec_commit_msg), pk_a));
}

test "p4i canonical JSON escaping matches python json.dumps (quote, backslash, control)" {
    const body = try commitBodyCanonical(std.testing.allocator, .{
        .job_id = esc_job_id,
        .pubkey = hex32(vec_pk_a),
        .commitment = hex32(vec_commitment),
        .bond_sats = 1,
        .block_height = 2,
    });
    defer std.testing.allocator.free(body);
    try std.testing.expectEqualStrings(esc_commit_body, body);
    const msg = commitSigningMsg(body);
    try std.testing.expectEqualSlices(u8, &hexMsg(esc_commit_msg), &msg);
}

test "p4i validateJobId: strip, empty, oversized, NUL" {
    try std.testing.expectEqualStrings("abc", try validateJobId("  abc\t\n"));
    try std.testing.expectError(error.InvalidJobId, validateJobId("   "));
    try std.testing.expectError(error.InvalidJobId, validateJobId(""));
    var big: [129]u8 = undefined;
    @memset(&big, 'x');
    try std.testing.expectError(error.InvalidJobId, validateJobId(&big));
    var ok128: [128]u8 = undefined;
    @memset(&ok128, 'y');
    _ = try validateJobId(&ok128);
    try std.testing.expectError(error.InvalidJobId, validateJobId("a\x00b"));
}

test "p4i envelope wire JSON: render -> verify -> tamper" {
    const sk_a = hex32(vec_sk_a);
    const pk_a = hex32(vec_pk_a);
    const cf: CommitFields = .{
        .job_id = vec_job_id,
        .pubkey = pk_a,
        .commitment = hex32(vec_commitment),
        .bond_sats = 100000,
        .block_height = 850000,
    };
    const sc = try signCommitEnvelope(sk_a, cf, std.testing.allocator, secp.aux_zero);
    const text = try renderCommitEnvelope(std.testing.allocator, sc, hex32(vec_salt));
    defer std.testing.allocator.free(text);
    const ok = verifyCommitEnvelope(std.testing.allocator, text);
    try std.testing.expectEqual(VerifyReason.ok, ok.reason);

    // tamper the signature -> bad_signature
    var tampered = try std.fmt.allocPrint(std.testing.allocator, "{s}", .{text});
    defer std.testing.allocator.free(tampered);
    const sig_start = std.mem.indexOf(u8, tampered, "\"signature\":\"") orelse unreachable;
    tampered[sig_start + "\"signature\":\"".len] = if (tampered[sig_start + "\"signature\":\"".len] == 'a') 'b' else 'a';
    const bad = verifyCommitEnvelope(std.testing.allocator, tampered);
    try std.testing.expectEqual(VerifyReason.bad_signature, bad.reason);

    // wrong op -> op_mismatch
    var wrong_op = try std.fmt.allocPrint(std.testing.allocator, "{s}", .{text});
    defer std.testing.allocator.free(wrong_op);
    const wrong_op2 = try std.mem.replaceOwned(u8, std.testing.allocator, wrong_op, "\"op\":\"commit\"", "\"op\":\"reveal\"");
    std.testing.allocator.free(wrong_op);
    wrong_op = wrong_op2;
    const wrong = verifyCommitEnvelope(std.testing.allocator, wrong_op);
    try std.testing.expectEqual(VerifyReason.op_mismatch, wrong.reason);
}

test "p4i mismatch detection: reveal does not open to commitment" {
    const pk_a = hex32(vec_pk_a);
    const salt = hex32(vec_salt);
    const out_sha = hex32(vec_out_sha);
    const lp = hex32(vec_lp_root);
    const commitment = hex32(vec_commitment);
    try std.testing.expect(try checkRevealOpensCommitment(vec_job_id, pk_a, commitment, salt, out_sha, lp));
    var flipped = out_sha;
    flipped[0] ^= 1;
    try std.testing.expect(!try checkRevealOpensCommitment(vec_job_id, pk_a, commitment, salt, flipped, lp));
    // different worker key -> different commitment (no cross-worker forgery)
    const pk_b = hex32(vec_pk_b);
    try std.testing.expect(!try checkRevealOpensCommitment(vec_job_id, pk_b, commitment, salt, out_sha, lp));
}

test "p4i round record: render -> verify matched -> tamper verdicts" {
    const pk_a = hex32(vec_pk_a);
    const salt = hex32(vec_salt);
    const out_sha = hex32(vec_out_sha);
    const lp = hex32(vec_lp_root);
    const commitment = hex32(vec_commitment);

    var output: [42]u8 = undefined;
    hexSlice(vec_output, &output);
    const rec0: RoundRecord = .{
        .job_id = vec_job_id,
        .model = "test-model",
        .worker_pk = pk_a,
        .commitment = commitment,
        .salt = salt,
        .output_sha256 = out_sha,
        .logprob_root = lp,
        .output_len = 42,
        .logprob_count = 5,
        .bond_sats = 100000,
        .commit_height = 850000,
        .reveal_height = 850010,
        .commit_sig = hex64(vec_commit_sig),
        .reveal_sig = hex64(vec_reveal_sig),
        .verdict = "matched",
        .receipt_sha256 = [_]u8{0} ** 32, // filled by render
    };
    _ = output.len;
    const text = try renderRoundRecord(std.testing.allocator, rec0);
    defer std.testing.allocator.free(text);
    try std.testing.expectEqual(RoundVerdict.matched, verifyRoundRecord(std.testing.allocator, text));

    // tampered output sha -> commitment_mismatch
    const tampered = try std.fmt.allocPrint(std.testing.allocator, "{s}", .{text});
    defer std.testing.allocator.free(tampered);
    const marker = "\"output_sha256\":\"";
    const at = std.mem.indexOf(u8, tampered, marker) orelse unreachable;
    tampered[at + marker.len] = if (tampered[at + marker.len] == 'c') 'd' else 'c';
    try std.testing.expectEqual(RoundVerdict.commitment_mismatch, verifyRoundRecord(std.testing.allocator, tampered));

    // tampered receipt hash -> bad_receipt_hash (commitment still matches)
    const tampered2 = try std.fmt.allocPrint(std.testing.allocator, "{s}", .{text});
    defer std.testing.allocator.free(tampered2);
    const rmarker = "\"receipt_sha256\":\"";
    const rat = std.mem.indexOf(u8, tampered2, rmarker) orelse unreachable;
    tampered2[rat + rmarker.len] = if (tampered2[rat + rmarker.len] == '0') '1' else '0';
    try std.testing.expectEqual(RoundVerdict.bad_receipt_hash, verifyRoundRecord(std.testing.allocator, tampered2));
}
test "p4i badge gate: only matched earns a replay badge; every mismatch verdict earns nothing" {
    try std.testing.expect(earnsReplayBadge(.matched));
    try std.testing.expect(!earnsReplayBadge(.commitment_mismatch));
    try std.testing.expect(!earnsReplayBadge(.bad_commit_signature));
    try std.testing.expect(!earnsReplayBadge(.bad_reveal_signature));
    try std.testing.expect(!earnsReplayBadge(.bad_receipt_hash));
    try std.testing.expect(!earnsReplayBadge(.malformed));
}
