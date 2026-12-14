// replay_report.zig — signed report of what matched under a chosen
// verification mode (spec §6 Badge 4, §8.3: run an explicit non-Qwencoin
// stock model under Qwencoin-enabled verification and publish what matched
// and why — BUILDLOG Stage 3 line 48).
//
// The report binds a p4i round record (job_id, model, worker key, commitment,
// verdict) to:
//   * an explicit checkpoint lineage token (stock | qwencoin) — which
//     checkpoint the worker actually ran (non-Qwencoin stock vs
//     Qwencoin-enabled),
//   * an explicit verification mode (standard | qwencoin) — under which
//     verification the round was re-run; mode=qwencoin means
//     Qwencoin-enabled verification and REQUIRES the verifier key to be a
//     pinned signer of a valid signed trust record (signer-set gate),
//   * the comparison contract token (deterministic-v1 earns; anything else
//     is published as-is and never silently upgraded),
//   * per-evidence items: one comparison digest each (must be one of the
//     round's output_sha256 / logprob_root — fabricated digests fail
//     closed), a matched/mismatch flag, and a human-readable reason.
//
// The verifier signs the report (BIP-340, deterministic aux=zeros over the
// canonical wire prefix); the signature key is the verifier key, never the
// worker key. Signing is over DOMAIN_TAG || wire-bytes-excluding-the-
// signature-field, so storing the signature never changes what was signed.
// Canonical binary wire format, strict decode.
const std = @import("std");
const secp = @import("secp.zig");
const p4i = @import("p4i.zig");
const trust = @import("trust.zig");

pub const protocol_version: []const u8 = "carl/replay-report/v2";
const DOMAIN_TAG = "carl/replay-report/v2|";

pub const max_model_len = 128;
pub const max_contract_len = 127;
pub const max_reason_len = 256;
pub const max_evidence = 1024;

pub const Error = error{
    BadLength,
    BadLineage,
    BadMode,
    BadVerdict,
    BadToken,
    ZeroField,
    BadEvidence,
    BadSignature,
    OutOfMemory,
};

/// Checkpoint lineage: which checkpoint was run. `stock` = explicit
/// non-Qwencoin stock model; `qwencoin` = Qwencoin-enabled checkpoint.
pub const CheckpointLineage = enum(u8) {
    stock,
    qwencoin,

    pub fn token(self: CheckpointLineage) []const u8 {
        return switch (self) {
            .stock => "stock",
            .qwencoin => "qwencoin",
        };
    }
    pub fn fromToken(s: []const u8) ?CheckpointLineage {
        if (std.mem.eql(u8, s, "stock")) return .stock;
        if (std.mem.eql(u8, s, "qwencoin")) return .qwencoin;
        return null;
    }
};

/// Verification mode the round was re-run under. `qwencoin` =
/// Qwencoin-enabled verification (verifier must be a pinned signer of a
/// valid trust record — enforced by the CLI signer-set gate).
pub const VerificationMode = enum(u8) {
    standard,
    qwencoin,

    pub fn token(self: VerificationMode) []const u8 {
        return switch (self) {
            .standard => "standard",
            .qwencoin => "qwencoin",
        };
    }
    pub fn fromToken(s: []const u8) ?VerificationMode {
        if (std.mem.eql(u8, s, "standard")) return .standard;
        if (std.mem.eql(u8, s, "qwencoin")) return .qwencoin;
        return null;
    }
};

/// Verdict token vocabulary check (the p4i verdict set — never free-form).
pub fn isVerdictToken(s: []const u8) bool {
    inline for (std.meta.fields(p4i.RoundVerdict)) |f| {
        if (std.mem.eql(u8, s, f.name)) return true;
    }
    return false;
}

/// Badge gate: ONLY a matched round earns the replay badge. Delegates to
/// p4i.earnsReplayBadge so the gate can never drift from the p4i verdict
/// semantics. Unknown/absent verdicts earn nothing (fail closed).
pub fn badgeEarned(verdict_token: []const u8) bool {
    if (!isVerdictToken(verdict_token)) return false;
    const v = std.meta.stringToEnum(p4i.RoundVerdict, verdict_token) orelse return false;
    return p4i.earnsReplayBadge(v);
}

/// Per-evidence item: one comparison, matched or mismatched, with the reason.
pub const EvidenceItem = struct {
    /// Hex32 evidence digest (must equal the round's output_sha256 or
    /// logprob_root — checked by checkRoundBinding).
    digest: [32]u8,
    /// true = matched, false = mismatch.
    matched: bool,
    /// Human-readable reason (1..256 bytes, printable ASCII).
    reason: []const u8,
};

fn isPrintable(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c > 0x7e) return false;
    }
    return true;
}

fn isZero(x: anytype) bool {
    for (x) |b| {
        if (b != 0) return false;
    }
    return true;
}

pub const ReplayReport = struct {
    protocol: []const u8,
    /// Job id string (p4i vocabulary: 1..128 bytes, no NUL).
    job_id: []const u8,
    /// Model token the worker ran (bound from the round record).
    model: []const u8,
    /// Worker public key (x-only) — ran the job.
    worker_pk: [32]u8,
    /// Verifier public key (x-only) — re-ran the job AND signs this report.
    verifier_pk: [32]u8,
    /// Commitment from the round record.
    commitment: [32]u8,
    /// Checkpoint lineage: explicit stock or qwencoin.
    lineage: CheckpointLineage,
    /// Verification mode: standard or qwencoin (Qwencoin-enabled).
    mode: VerificationMode,
    /// Verdict token copied from the p4i round record (must match).
    verdict: []const u8,
    /// Per-evidence items (at least one; digests bound to the round).
    evidence: []const EvidenceItem,
    /// Comparison contract token (e.g. "deterministic-v1").
    contract: []const u8,
    /// BIP-340 signature by the verifier key over the wire prefix.
    signature: [64]u8,

    pub fn deinit(self: ReplayReport, allocator: std.mem.Allocator) void {
        allocator.free(self.job_id);
        allocator.free(self.model);
        allocator.free(self.verdict);
        for (self.evidence) |ev| allocator.free(ev.reason);
        allocator.free(self.evidence);
        allocator.free(self.contract);
    }

    pub fn validate(self: ReplayReport) Error!void {
        if (isZero(self.worker_pk)) return error.ZeroField;
        if (isZero(self.verifier_pk)) return error.ZeroField;
        if (isZero(self.commitment)) return error.ZeroField;
        if (isZero(self.signature)) return error.ZeroField;
        if (self.job_id.len == 0 or self.job_id.len > p4i.max_job_id_bytes or
            std.mem.indexOfScalar(u8, self.job_id, 0) != null) return error.BadToken;
        if (self.model.len == 0 or self.model.len > max_model_len or !isPrintable(self.model)) return error.BadToken;
        if (self.contract.len == 0 or self.contract.len > max_contract_len or !isPrintable(self.contract)) return error.BadToken;
        if (!isVerdictToken(self.verdict)) return error.BadVerdict;
        if (self.evidence.len == 0 or self.evidence.len > max_evidence) return error.BadEvidence;
        var i: usize = 0;
        while (i < self.evidence.len) : (i += 1) {
            const ev = self.evidence[i];
            if (isZero(ev.digest)) return error.ZeroField;
            if (ev.reason.len == 0 or ev.reason.len > max_reason_len or !isPrintable(ev.reason)) return error.BadEvidence;
            var j = i + 1;
            while (j < self.evidence.len) : (j += 1) {
                if (std.mem.eql(u8, &ev.digest, &self.evidence[j].digest)) return error.BadEvidence;
            }
        }
    }

    pub fn wireLen(self: ReplayReport) usize {
        var len: usize = 0;
        len += 2 + self.job_id.len;
        len += 2 + self.model.len;
        len += 32 * 3; // worker_pk, verifier_pk, commitment
        len += 2; // lineage, mode
        len += 2 + self.verdict.len;
        len += 2 + self.contract.len;
        len += 2; // evidence count
        for (self.evidence) |ev| len += 32 + 1 + 2 + ev.reason.len;
        len += 64; // signature
        return len;
    }

    /// Encode the full wire form. The signature field is last; the signing
    /// prefix is everything before it (see signingBytes).
    pub fn encode(self: ReplayReport, allocator: std.mem.Allocator) ![]u8 {
        const buf = try allocator.alloc(u8, self.wireLen());
        var pos: usize = 0;
        const putU16 = struct {
            fn f(b: []u8, p: *usize, v: usize) void {
                std.mem.writeInt(u16, b[p.*..][0..2], @intCast(v), .big);
                p.* += 2;
            }
        };
        putU16.f(buf, &pos, self.job_id.len);
        @memcpy(buf[pos..][0..self.job_id.len], self.job_id);
        pos += self.job_id.len;
        putU16.f(buf, &pos, self.model.len);
        @memcpy(buf[pos..][0..self.model.len], self.model);
        pos += self.model.len;
        @memcpy(buf[pos..][0..32], &self.worker_pk);
        pos += 32;
        @memcpy(buf[pos..][0..32], &self.verifier_pk);
        pos += 32;
        @memcpy(buf[pos..][0..32], &self.commitment);
        pos += 32;
        buf[pos] = @intFromEnum(self.lineage);
        pos += 1;
        buf[pos] = @intFromEnum(self.mode);
        pos += 1;
        putU16.f(buf, &pos, self.verdict.len);
        @memcpy(buf[pos..][0..self.verdict.len], self.verdict);
        pos += self.verdict.len;
        putU16.f(buf, &pos, self.contract.len);
        @memcpy(buf[pos..][0..self.contract.len], self.contract);
        pos += self.contract.len;
        putU16.f(buf, &pos, self.evidence.len);
        for (self.evidence) |ev| {
            @memcpy(buf[pos..][0..32], &ev.digest);
            pos += 32;
            buf[pos] = @intFromBool(ev.matched);
            pos += 1;
            putU16.f(buf, &pos, ev.reason.len);
            @memcpy(buf[pos..][0..ev.reason.len], ev.reason);
            pos += ev.reason.len;
        }
        @memcpy(buf[pos..][0..64], &self.signature);
        return buf;
    }

    /// The bytes the signature covers: DOMAIN_TAG || wire-excluding-signature.
    pub fn signingBytes(self: ReplayReport, allocator: std.mem.Allocator) ![]u8 {
        var zero = self;
        zero.signature = [_]u8{0} ** 64;
        const prefix = try zero.encode(allocator);
        defer allocator.free(prefix);
        const out = try allocator.alloc(u8, DOMAIN_TAG.len + prefix.len);
        @memcpy(out[0..DOMAIN_TAG.len], DOMAIN_TAG);
        @memcpy(out[DOMAIN_TAG.len..], prefix);
        return out;
    }

    pub fn decode(allocator: std.mem.Allocator, bytes: []const u8) Error!ReplayReport {
        var pos: usize = 0;
        const take = struct {
            fn f(b: []const u8, p: *usize, n: usize) Error![]const u8 {
                if (b.len < p.* + n) return error.BadLength;
                const s = b[p.*..][0..n];
                p.* += n;
                return s;
            }
        };
        const takeU16 = struct {
            fn f(b: []const u8, p: *usize) Error!usize {
                if (b.len < p.* + 2) return error.BadLength;
                const v = std.mem.readInt(u16, b[p.*..][0..2], .big);
                p.* += 2;
                return v;
            }
        };

        const job_id = try allocator.dupe(u8, try take.f(bytes, &pos, try takeU16.f(bytes, &pos)));
        errdefer allocator.free(job_id);
        const model = try allocator.dupe(u8, try take.f(bytes, &pos, try takeU16.f(bytes, &pos)));
        errdefer allocator.free(model);
        var worker_pk: [32]u8 = undefined;
        @memcpy(&worker_pk, try take.f(bytes, &pos, 32));
        var verifier_pk: [32]u8 = undefined;
        @memcpy(&verifier_pk, try take.f(bytes, &pos, 32));
        var commitment: [32]u8 = undefined;
        @memcpy(&commitment, try take.f(bytes, &pos, 32));
        const lineage_byte = (try take.f(bytes, &pos, 1))[0];
        if (lineage_byte > 1) return error.BadLineage;
        const lineage: CheckpointLineage = @enumFromInt(lineage_byte);
        const mode_byte = (try take.f(bytes, &pos, 1))[0];
        if (mode_byte > 1) return error.BadMode;
        const mode: VerificationMode = @enumFromInt(mode_byte);
        const verdict = try allocator.dupe(u8, try take.f(bytes, &pos, try takeU16.f(bytes, &pos)));
        errdefer allocator.free(verdict);
        const contract = try allocator.dupe(u8, try take.f(bytes, &pos, try takeU16.f(bytes, &pos)));
        errdefer allocator.free(contract);
        const evidence_count = try takeU16.f(bytes, &pos);
        if (evidence_count == 0 or evidence_count > max_evidence) return error.BadEvidence;
        const evidence = try allocator.alloc(EvidenceItem, evidence_count);
        var filled: usize = 0;
        errdefer {
            for (evidence[0..filled]) |ev| allocator.free(ev.reason);
            allocator.free(evidence);
        }
        while (filled < evidence_count) : (filled += 1) {
            var digest: [32]u8 = undefined;
            @memcpy(&digest, try take.f(bytes, &pos, 32));
            const matched = (try take.f(bytes, &pos, 1))[0] != 0;
            const reason = try allocator.dupe(u8, try take.f(bytes, &pos, try takeU16.f(bytes, &pos)));
            evidence[filled] = .{ .digest = digest, .matched = matched, .reason = reason };
        }
        var signature: [64]u8 = undefined;
        @memcpy(&signature, try take.f(bytes, &pos, 64));
        if (pos != bytes.len) return error.BadLength; // strict: no trailing bytes

        const rep = ReplayReport{
            .protocol = protocol_version,
            .job_id = job_id,
            .model = model,
            .worker_pk = worker_pk,
            .verifier_pk = verifier_pk,
            .commitment = commitment,
            .lineage = lineage,
            .mode = mode,
            .verdict = verdict,
            .evidence = evidence,
            .contract = contract,
            .signature = signature,
        };
        // NOTE: no `errdefer rep.deinit` here — every owned field already
        // has its own errdefer above (job_id/model/verdict/contract/evidence
        // + per-item reasons), and rep.deinit frees the SAME fields. A second
        // errdefer over them double-frees on any validate() failure (caught by
        // the tampered-wire regression test: SIGSEGV in free-memset poison).
        try rep.validate();
        return rep;
    }

    /// Sign with the verifier key (deterministic: aux = zeros). Fills the
    /// signature and verifier_pk fields and sanity-verifies before return.
    pub fn sign(self: *ReplayReport, sk: secp.SecretKey) Error!void {
        // Bind the signer's pk BEFORE computing the signed message: the wire
        // embeds verifier_pk, so signing before the assignment would cover a
        // different message than verifySignature() reconstructs.
        const pk = secp.publicKeyFromSecret(sk) catch return error.BadSignature;
        self.verifier_pk = pk;
        const msg = try self.signingBytes(std.heap.page_allocator);
        defer std.heap.page_allocator.free(msg);
        const sig = secp.signMsg(sk, msg, secp.aux_zero) catch return error.BadSignature;
        if (!secp.verify(sig, msg, pk)) return error.BadSignature;
        self.signature = sig;
    }

    /// Verify the signature against the embedded verifier_pk.
    pub fn verifySignature(self: ReplayReport) Error!void {
        if (isZero(self.signature)) return error.BadSignature;
        const msg = try self.signingBytes(std.heap.page_allocator);
        defer std.heap.page_allocator.free(msg);
        if (!secp.verify(self.signature, msg, self.verifier_pk)) return error.BadSignature;
    }
};

// ---------------------------------------------------------------------------
// Round binding (fail-closed; the CLI enforces this at mint + show time)
// ---------------------------------------------------------------------------

/// Cross-check a report against the p4i round record it publishes:
/// job_id, model, worker_pk, commitment and verdict must all agree, every
/// evidence digest must BE one of the round's digests (output_sha256 or
/// logprob_root — no fabricated digests), and BOTH digests must be covered
/// by at least one evidence item (publish what matched AND what didn't).
pub fn checkRoundBinding(rep: ReplayReport, round: p4i.RoundRecord) Error!void {
    if (!std.mem.eql(u8, rep.job_id, round.job_id)) return error.BadEvidence;
    if (!std.mem.eql(u8, rep.model, round.model)) return error.BadEvidence;
    if (!std.mem.eql(u8, &rep.worker_pk, &round.worker_pk)) return error.BadEvidence;
    if (!std.mem.eql(u8, &rep.commitment, &round.commitment)) return error.BadEvidence;
    if (!std.mem.eql(u8, rep.verdict, round.verdict)) return error.BadVerdict;
    // verdict <-> evidence consistency: a matched round must publish every
    // evidence item as matched (a "matched" verdict with a mismatched
    // evidence item is an internal contradiction — fail closed).
    if (std.mem.eql(u8, rep.verdict, "matched")) {
        for (rep.evidence) |ev| {
            if (!ev.matched) return error.BadEvidence;
        }
    }
    var seen_out = false;
    var seen_lp = false;
    for (rep.evidence) |ev| {
        if (std.mem.eql(u8, &ev.digest, &round.output_sha256)) {
            seen_out = true;
        } else if (std.mem.eql(u8, &ev.digest, &round.logprob_root)) {
            seen_lp = true;
        } else {
            return error.BadEvidence; // digest not from this round
        }
    }
    if (!seen_out or !seen_lp) return error.BadEvidence;
}

/// Human label for an evidence digest given its round ("output_sha256" |
/// "logprob_root" | null when the digest is not from this round).
pub fn digestLabel(digest: [32]u8, round: p4i.RoundRecord) ?[]const u8 {
    if (std.mem.eql(u8, &digest, &round.output_sha256)) return "output_sha256";
    if (std.mem.eql(u8, &digest, &round.logprob_root)) return "logprob_root";
    return null;
}

// ---------------------------------------------------------------------------
// Qwencoin-enabled signer-set gate
// ---------------------------------------------------------------------------

pub const TrustGateError = error{
    BadRecord,
    BadSignature,
    Expired,
    VerifierNotPinned,
};

/// Qwencoin-enabled verification requires the verifier key to be a pinned
/// (non-revoked) signer of a valid signed, unexpired trust record. Fail
/// closed with distinct errors — an unpinned verifier is NOT
/// Qwencoin-enabled no matter what the mode token claims.
pub fn checkQwencoinEnabled(verifier_pk: [32]u8, trust_wire: []const u8, now: i64, allocator: std.mem.Allocator) TrustGateError!void {
    var r = trust.decode(allocator, trust_wire) catch return error.BadRecord;
    defer r.deinit(allocator);
    trust.validate(r) catch return error.BadRecord;
    const sig_ok = trust.verifySignature(r, allocator) catch false;
    if (!sig_ok) return error.BadSignature;
    if (r.expires_at <= now) return error.Expired;
    var pinned = false;
    const signers = trust.trustedSignersOf(r, allocator) catch return error.BadRecord;
    defer allocator.free(signers);
    for (signers) |k| {
        if (std.mem.eql(u8, &k, &verifier_pk)) pinned = true;
    }
    if (!pinned) return error.VerifierNotPinned;
    for (r.revoked) |rk| {
        if (std.mem.eql(u8, &rk, &verifier_pk)) return error.VerifierNotPinned;
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

const test_sk = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const test_worker_sk = "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60";

fn skOf(hex: []const u8) secp.SecretKey {
    var sk: secp.SecretKey = undefined;
    secp.fromHex(hex, &sk) catch @panic("test key");
    return sk;
}

fn testRound(verdict: []const u8) p4i.RoundRecord {
    return .{
        .protocol = p4i.protocol_version,
        .job_id = "carl-replay-report-test-job",
        .model = "fixture-stock-model-v1",
        .worker_pk = [_]u8{0xAA} ** 32,
        .commitment = [_]u8{0xCC} ** 32,
        .salt = [_]u8{0x55} ** 32,
        .output_sha256 = [_]u8{0x11} ** 32,
        .logprob_root = [_]u8{0x22} ** 32,
        .output_len = 26,
        .logprob_count = 3,
        .bond_sats = 1000,
        .commit_height = 850000,
        .reveal_height = 850010,
        .commit_sig = [_]u8{0x33} ** 64,
        .reveal_sig = [_]u8{0x44} ** 64,
        .verdict = verdict,
        .receipt_sha256 = [_]u8{0x66} ** 32,
    };
}

fn testRep(over: struct {
    verdict: []const u8 = "matched",
    lineage: CheckpointLineage = .stock,
    mode: VerificationMode = .qwencoin,
}) ReplayReport {
    return .{
        .protocol = protocol_version,
        .job_id = "carl-replay-report-test-job",
        .model = "fixture-stock-model-v1",
        .worker_pk = [_]u8{0xAA} ** 32,
        .verifier_pk = [_]u8{0xBB} ** 32,
        .commitment = [_]u8{0xCC} ** 32,
        .lineage = over.lineage,
        .mode = over.mode,
        .verdict = over.verdict,
        .evidence = &.{
            .{ .digest = [_]u8{0x11} ** 32, .matched = true, .reason = "output_sha256 matched" },
            .{ .digest = [_]u8{0x22} ** 32, .matched = true, .reason = "logprob_root matched" },
        },
        .contract = "deterministic-v1",
        .signature = [_]u8{0xDD} ** 64,
    };
}

test "replay report: encode/decode round-trip binds every field" {
    const allocator = testing.allocator;
    var rep = testRep(.{});
    try rep.sign(skOf(test_sk));
    const wire = try rep.encode(allocator);
    defer allocator.free(wire);
    const dec = try ReplayReport.decode(allocator, wire);
    defer dec.deinit(allocator);
    try testing.expectEqualStrings(rep.job_id, dec.job_id);
    try testing.expectEqualStrings(rep.model, dec.model);
    try testing.expectEqualStrings(rep.verdict, dec.verdict);
    try testing.expectEqualStrings(rep.contract, dec.contract);
    try testing.expectEqual(rep.lineage, dec.lineage);
    try testing.expectEqual(rep.mode, dec.mode);
    try testing.expectEqualSlices(u8, &rep.worker_pk, &dec.worker_pk);
    try testing.expectEqualSlices(u8, &rep.verifier_pk, &dec.verifier_pk);
    try testing.expectEqualSlices(u8, &rep.commitment, &dec.commitment);
    try testing.expectEqualSlices(u8, &rep.signature, &dec.signature);
    try testing.expectEqual(rep.evidence.len, dec.evidence.len);
    for (rep.evidence, dec.evidence) |a, b| {
        try testing.expectEqualSlices(u8, &a.digest, &b.digest);
        try testing.expectEqual(a.matched, b.matched);
        try testing.expectEqualStrings(a.reason, b.reason);
    }
}

test "replay report: signature verifies against verifier key, deterministic" {
    var rep = testRep(.{});
    try rep.sign(skOf(test_sk));
    try rep.verifySignature();
    // Deterministic signing: same key -> byte-identical signature.
    var rep2 = testRep(.{});
    try rep2.sign(skOf(test_sk));
    try testing.expectEqualSlices(u8, &rep.signature, &rep2.signature);
    // A DIFFERENT key's signature must not verify under the claimed pk.
    var bad = testRep(.{});
    try bad.sign(skOf(test_worker_sk)); // sets verifier_pk to the other key
    bad.verifier_pk = rep.verifier_pk; // lie about the signer
    try testing.expectError(error.BadSignature, bad.verifySignature());
}

test "replay report: tampered wire byte breaks the signature" {
    const allocator = testing.allocator;
    var rep = testRep(.{});
    try rep.sign(skOf(test_sk));
    const wire = try rep.encode(allocator);
    defer allocator.free(wire);
    var tampered = wire;
    tampered[8] ^= 0xFF; // inside job_id/model region — any non-sig byte
    var dec = ReplayReport.decode(allocator, tampered) catch |err| {
        // A flipped byte can also break decode bounds; either way it fails.
        try testing.expect(err == error.BadSignature or err == error.BadLength or err == error.BadToken or err == error.BadVerdict or err == error.BadEvidence);
        return;
    };
    defer dec.deinit(allocator);
    try testing.expectError(error.BadSignature, dec.verifySignature());
}

test "replay report: validate failure after full decode frees exactly once" {
    // Regression (Stage 3 line 48 E2E, tampered-wire check): a mid-wire byte
    // flip that lands inside a string field can yield a structurally complete
    // wire whose validate() fails. decode must return the error WITHOUT
    // double-freeing the already-errdefer'd fields (a second `errdefer
    // rep.deinit` over them crashed with SIGSEGV in free-memset poison).
    const allocator = testing.allocator;
    var rep = testRep(.{});
    try rep.sign(skOf(test_sk));
    const wire = try rep.encode(allocator);
    defer allocator.free(wire);
    // verdict offset: 2+len(job)+2+len(model)+96 keys+2 lineage/mode
    const verdict_off = 2 + rep.job_id.len + 2 + rep.model.len + 96 + 2;
    var bad_verdict = try allocator.dupe(u8, wire);
    defer allocator.free(bad_verdict);
    bad_verdict[verdict_off + 2] = 0x01; // verdict CONTENT byte (after len prefix) -> non-printable -> BadVerdict at validate()
    try testing.expectError(error.BadVerdict, ReplayReport.decode(allocator, bad_verdict));
    // same for the contract field (after verdict content + its len prefix)
    const contract_off = verdict_off + 2 + rep.verdict.len + 2;
    var bad_contract = try allocator.dupe(u8, wire);
    defer allocator.free(bad_contract);
    bad_contract[contract_off] = 0x01;
    try testing.expectError(error.BadToken, ReplayReport.decode(allocator, bad_contract));
}

test "replay report: bad lineage/mode bytes fail closed at decode" {
    const allocator = testing.allocator;
    var rep = testRep(.{});
    try rep.sign(skOf(test_sk));
    const wire = try rep.encode(allocator);
    defer allocator.free(wire);
    // lineage byte sits after job_id(2+len)+model(2+len)+96 key bytes
    const lin_off = 2 + rep.job_id.len + 2 + rep.model.len + 96;
    // dupe per case: mutating one alias would corrupt the shared wire buffer
    var bad_lin = try allocator.dupe(u8, wire);
    defer allocator.free(bad_lin);
    bad_lin[lin_off] = 2;
    try testing.expectError(error.BadLineage, ReplayReport.decode(allocator, bad_lin));
    var bad_mode = try allocator.dupe(u8, wire);
    defer allocator.free(bad_mode);
    bad_mode[lin_off + 1] = 2;
    try testing.expectError(error.BadMode, ReplayReport.decode(allocator, bad_mode));
}

test "replay report: verdict vocabulary is the p4i verdict set" {
    try testing.expect(isVerdictToken("matched"));
    try testing.expect(isVerdictToken("commitment_mismatch"));
    try testing.expect(isVerdictToken("bad_commit_signature"));
    try testing.expect(isVerdictToken("bad_reveal_signature"));
    try testing.expect(isVerdictToken("bad_receipt_hash"));
    try testing.expect(isVerdictToken("malformed"));
    try testing.expect(!isVerdictToken("ok"));
    try testing.expect(!isVerdictToken(""));
    // badge gate pinned over ALL SIX verdicts: only matched earns.
    try testing.expect(badgeEarned("matched"));
    try testing.expect(!badgeEarned("commitment_mismatch"));
    try testing.expect(!badgeEarned("bad_commit_signature"));
    try testing.expect(!badgeEarned("bad_reveal_signature"));
    try testing.expect(!badgeEarned("bad_receipt_hash"));
    try testing.expect(!badgeEarned("malformed"));
    try testing.expect(!badgeEarned("bogus"));
}

test "replay report: lineage/mode tokens are explicit and independent" {
    try testing.expectEqual(CheckpointLineage.stock, CheckpointLineage.fromToken("stock").?);
    try testing.expectEqual(CheckpointLineage.qwencoin, CheckpointLineage.fromToken("qwencoin").?);
    try testing.expectEqual(@as(?CheckpointLineage, null), CheckpointLineage.fromToken(" Stock"));
    try testing.expectEqual(VerificationMode.standard, VerificationMode.fromToken("standard").?);
    try testing.expectEqual(VerificationMode.qwencoin, VerificationMode.fromToken("qwencoin").?);
    // A stock checkpoint under qwencoin-enabled verification is a valid combo
    // (that IS the Stage 3 line 48 scenario); nothing couples the two enums.
    const rep = testRep(.{ .lineage = .stock, .mode = .qwencoin });
    try rep.validate();
}

test "replay report: round binding accepts the real round, rejects drift" {
    const round = testRound("matched");
    const good = testRep(.{ .verdict = "matched" });
    try checkRoundBinding(good, round);
    // wrong worker key
    var bad_pk = testRep(.{ .verdict = "matched" });
    bad_pk.worker_pk = [_]u8{0x99} ** 32;
    try testing.expectError(error.BadEvidence, checkRoundBinding(bad_pk, round));
    // wrong commitment
    var bad_cm = testRep(.{ .verdict = "matched" });
    bad_cm.commitment = [_]u8{0x99} ** 32;
    try testing.expectError(error.BadEvidence, checkRoundBinding(bad_cm, round));
    // verdict drift (report says matched, round says mismatch)
    const mismatch_round = testRound("commitment_mismatch");
    try testing.expectError(error.BadVerdict, checkRoundBinding(good, mismatch_round));
    // fabricated digest not from the round
    var bad_dg = testRep(.{ .verdict = "matched" });
    bad_dg.evidence = &.{
        .{ .digest = [_]u8{0x11} ** 32, .matched = true, .reason = "a" },
        .{ .digest = [_]u8{0x77} ** 32, .matched = true, .reason = "b" },
    };
    try testing.expectError(error.BadEvidence, checkRoundBinding(bad_dg, round));
    // missing coverage: only output_sha256 published, logprob_root absent
    var thin = testRep(.{ .verdict = "matched" });
    thin.evidence = &.{.{ .digest = [_]u8{0x11} ** 32, .matched = true, .reason = "a" }};
    try testing.expectError(error.BadEvidence, checkRoundBinding(thin, round));
    // digest label helper
    try testing.expectEqualStrings("output_sha256", digestLabel([_]u8{0x11} ** 32, round).?);
    try testing.expectEqualStrings("logprob_root", digestLabel([_]u8{0x22} ** 32, round).?);
    try testing.expectEqual(@as(?[]const u8, null), digestLabel([_]u8{0x99} ** 32, round));
}

test "replay report: validation fails closed on empty/dup/zero/long fields" {
    const rep = testRep(.{});
    try rep.validate(); // baseline valid
    var e1 = testRep(.{});
    e1.evidence = &.{};
    try testing.expectError(error.BadEvidence, e1.validate());
    var e2 = testRep(.{});
    e2.evidence = &.{
        .{ .digest = [_]u8{0x11} ** 32, .matched = true, .reason = "a" },
        .{ .digest = [_]u8{0x11} ** 32, .matched = false, .reason = "b" },
    };
    try testing.expectError(error.BadEvidence, e2.validate());
    var e3 = testRep(.{});
    e3.evidence = &.{
        .{ .digest = [_]u8{0} ** 32, .matched = true, .reason = "a" },
        testRep(.{}).evidence[1],
    };
    try testing.expectError(error.ZeroField, e3.validate());
    var e4 = testRep(.{});
    e4.evidence = &.{
        .{ .digest = [_]u8{0x11} ** 32, .matched = true, .reason = "x" ** (max_reason_len + 1) },
        testRep(.{}).evidence[1],
    };
    try testing.expectError(error.BadEvidence, e4.validate());
    var e5 = testRep(.{});
    e5.verdict = "not-a-verdict";
    try testing.expectError(error.BadVerdict, e5.validate());
    var e6 = testRep(.{});
    e6.model = "";
    try testing.expectError(error.BadToken, e6.validate());
}

test "replay report: qwencoin-enabled gate pins the verifier signer set" {
    const allocator = testing.allocator;
    // Build a trust record pinning the verifier key, signed by that key.
    const verifier_sk = skOf(test_sk);
    const verifier_pk = try secp.publicKeyFromSecret(verifier_sk);
    const now: i64 = 1_800_000_000;
    var rec = trust.TrustRecord{
        .version = trust.TRUST_VERSION,
        .key_epoch = 1,
        .published_at = now - 10,
        .expires_at = now + 86400,
        .trust_keys = try allocator.alloc(trust.TrustKey, 1),
        .revoked = &.{},
        .signer = verifier_pk,
        .signature = [_]u8{0} ** 64,
    };
    rec.trust_keys[0] = .{ .key = verifier_pk, .added_at = now - 10 };
    rec.signature = try trust.sign(rec, allocator, verifier_sk);
    const wire = try trust.encode(rec, allocator);
    defer allocator.free(wire);
    defer allocator.free(rec.trust_keys);

    // pinned verifier passes
    try checkQwencoinEnabled(verifier_pk, wire, now, allocator);
    // an unpinned key fails closed
    const other_pk = try secp.publicKeyFromSecret(skOf(test_worker_sk));
    try testing.expectError(error.VerifierNotPinned, checkQwencoinEnabled(other_pk, wire, now, allocator));
    // tampered trust record fails (bad signature or record)
    var tampered = wire;
    tampered[tampered.len - 1] ^= 0xFF;
    if (checkQwencoinEnabled(verifier_pk, tampered, now, allocator)) |_| {
        return error.TestExpectedError;
    } else |e| {
        try testing.expect(e == error.BadSignature or e == error.BadRecord);
    }
}
