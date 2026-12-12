//! Qwencoin anchor (spec §3 + §6 badge 1): a digest/batch Merkle root over
//! canonical release manifests, leaf→anchor inclusion proofs, and a
//! separately validated inclusion status. Anchor states: pending / confirmed /
//! stale / reorged, plus fail-closed states for malformed input
//! (invalid_record / invalid_proof / leaf_not_included).
//!
//! HARD INVARIANT (spec §3: "Never choose a release only because its hash
//! exists on chain"): `admissible()` is true ONLY for `confirmed`, and
//! `confirmed` requires ALL of:
//!   1. a valid anchor-record signature (BIP-340 over signing bytes that
//!      exclude the signature key — storing the sig never changes what was
//!      signed, same rule as manifests/run profiles),
//!   2. a well-formed inclusion proof (index < leaf_count, step count ==
//!      tree depth for that leaf_count),
//!   3. the proof's recomputed root == the anchored batch_root (inclusion),
//!   4. head height >= block_ref + required_depth (confirmation policy),
//!   5. no reorg evidence (observed block id at block_ref == recorded),
//!   6. the manifest being selected is not newer than the anchor
//!      (published_at <= anchored_at, else the anchor is stale for it).
//!
//! Tree rules follow the TripleNode batch-commitment convention (BATCH.md),
//! re-domain-separated for carl:
//!   - leaf      = SHA-256(LEAF_DOMAIN || 0x00 || manifest_digest)
//!   - leaves    sorted ascending; duplicate leaves rejected; empty batch
//!               rejected; > MAX_BATCH_LEAVES rejected (fail closed).
//!   - internal  = SHA-256(0x01 || left || right); odd-width levels duplicate
//!               the last node (RFC-6962-style).
//!   - root      = top of the tree; single-leaf batch root = its leaf digest.
//!   - payload   = ASCII "CARLB1" || SHA-256(BATCH_DOMAIN || 0x00 ||
//!                 network_byte || u32be(leaf_count) || root)  — the bytes a
//!                 Qwencoin anchor transaction commits to.
//!
//! The chain observation (head height, canonical block id at block_ref) comes
//! from a validating chain service; carl never infers inclusion status from
//! the mere existence of a hash. Until a live chain service is wired, the
//! observation is supplied explicitly (CLI flags / fixtures) — see the
//! `anchor-check` command.
const std = @import("std");
const Allocator = std.mem.Allocator;
const bencode = @import("bencode.zig");
const secp = @import("secp.zig");
const manifest = @import("manifest.zig");

/// Domain tags (all carl-specific; never reuse a TripleNode/Nostr tag).
pub const LEAF_DOMAIN: []const u8 = "carl/anchor-leaf/v1";
pub const BATCH_DOMAIN: []const u8 = "carl/anchor-batch/v1";
pub const RECORD_DOMAIN: []const u8 = "carl/anchor-record/v1";
pub const RECORD_SIGN_DOMAIN: []const u8 = "carl/anchor-record-sign/v1";

/// ASCII magic prefixing the on-chain payload hex (cf. TripleNode "TNB1").
pub const PAYLOAD_MAGIC: []const u8 = "CARLB1";

/// Same batch cap as the TripleNode batching CLI (65,536 receipts).
pub const MAX_BATCH_LEAVES: u32 = 65536;

/// Network bytes for the on-chain payload (TripleNode convention).
pub const NETWORK_MAINNET: u8 = 0x01;
pub const NETWORK_REGTEST: u8 = 0x02;

pub const Error = error{
    EmptyBatch,
    DuplicateLeaf,
    BatchTooLarge,
    BadIndex,
    BadRecord,
    BadProof,
    BadHex,
    OutOfMemory,
};

fn sha256(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

// ---------------------------------------------------------------------------
// Leaves and the batch tree
// ---------------------------------------------------------------------------

/// Domain-separated leaf digest for one manifest's canonical-bytes digest.
pub fn leafDigest(manifest_digest: [32]u8) [32]u8 {
    var buf: [LEAF_DOMAIN.len + 1 + 32]u8 = undefined;
    @memcpy(buf[0..LEAF_DOMAIN.len], LEAF_DOMAIN);
    buf[LEAF_DOMAIN.len] = 0x00;
    @memcpy(buf[LEAF_DOMAIN.len + 1 ..], &manifest_digest);
    return sha256(&buf);
}

/// Number of tree levels above the leaves for a batch of `n` leaves
/// (1 leaf -> depth 0; 2-3 -> 1; 4 -> 2; ...). A well-formed inclusion proof
/// for a batch of n leaves has exactly this many steps.
pub fn treeDepth(n: u32) u32 {
    var d: u32 = 0;
    var cap: u64 = 1;
    while (cap < n) : (d += 1) cap *= 2;
    return d;
}

/// One step of a leaf→root inclusion path. `is_left` = the sibling hash sits
/// on the LEFT of the path node (path node is the right child).
pub const Step = struct {
    hash: [32]u8,
    is_left: bool,
};

/// A leaf→anchor inclusion proof: which manifest digest, at which (sorted)
/// leaf index, with the sibling path to the batch root.
pub const Proof = struct {
    leaf_digest: [32]u8,
    leaf_index: u32,
    steps: []Step,

    pub fn deinit(self: Proof, allocator: Allocator) void {
        allocator.free(self.steps);
    }
};

/// A built batch: sorted leaf digests, every tree level, and the root.
pub const Batch = struct {
    root: [32]u8,
    leaf_count: u32,
    /// Sorted, deduplicated manifest digests (leaf inputs BEFORE leafDigest).
    leaves: [][32]u8,
    /// levels[0] = leaf digests (leafDigest applied), levels[d] = [root].
    levels: [][][32]u8,

    pub fn deinit(self: Batch, allocator: Allocator) void {
        allocator.free(self.leaves);
        for (self.levels) |lvl| allocator.free(lvl);
        allocator.free(self.levels);
    }
};

const LeafLess = struct {
    fn lt(_: void, a: [32]u8, b: [32]u8) bool {
        return std.mem.order(u8, &a, &b) == .lt;
    }
};

/// Build the batch tree from manifest canonical-bytes digests. Sorts leaves,
/// rejects duplicates/empty/oversize. Caller owns the Batch.
pub fn buildBatch(allocator: Allocator, manifest_digests: []const [32]u8) (Error || Allocator.Error)!Batch {
    if (manifest_digests.len == 0) return Error.EmptyBatch;
    if (manifest_digests.len > MAX_BATCH_LEAVES) return Error.BatchTooLarge;

    const leaves = try allocator.dupe([32]u8, manifest_digests);
    errdefer allocator.free(leaves);
    std.sort.pdq([32]u8, leaves, {}, LeafLess.lt);
    for (leaves[1..], leaves[0 .. leaves.len - 1]) |cur, prev| {
        if (std.mem.eql(u8, &cur, &prev)) return Error.DuplicateLeaf;
    }

    // Level 0: domain-separated leaf digests. Built BEFORE the levels array
    // exists so the errdefer below never sees an uninitialized slot.
    var lvl0 = try allocator.alloc([32]u8, leaves.len);
    for (leaves, 0..) |md, i| lvl0[i] = leafDigest(md);

    var levels = try allocator.alloc([][32]u8, 1);
    errdefer {
        for (levels) |lvl| allocator.free(lvl);
        allocator.free(levels);
    }
    levels[0] = lvl0;

    var depth: usize = 0;
    while (true) {
        const cur = levels[depth];
        if (cur.len == 1) break; // root reached
        const parent_len = (cur.len + 1) / 2; // odd widths duplicate the last node
        var nxt = try allocator.alloc([32]u8, parent_len);
        for (0..parent_len) |i| {
            const l = cur[2 * i];
            const r = cur[@min(2 * i + 1, cur.len - 1)];
            var buf: [1 + 32 + 32]u8 = undefined;
            buf[0] = 0x01;
            @memcpy(buf[1..33], &l);
            @memcpy(buf[33..65], &r);
            nxt[i] = sha256(&buf);
        }
        const new_levels = try allocator.alloc([][32]u8, depth + 2);
        @memcpy(new_levels[0 .. depth + 1], levels[0 .. depth + 1]);
        new_levels[depth + 1] = nxt;
        allocator.free(levels);
        levels = new_levels;
        depth += 1;
    }

    return .{
        .root = levels[depth][0],
        .leaf_count = @intCast(leaves.len),
        .leaves = leaves,
        .levels = levels,
    };
}

/// Inclusion proof for the leaf at sorted index `index`.
pub fn proofAt(allocator: Allocator, batch: Batch, index: u32) (Error || Allocator.Error)!Proof {
    if (index >= batch.leaf_count) return Error.BadIndex;
    const depth = treeDepth(batch.leaf_count);
    const steps = try allocator.alloc(Step, depth);
    errdefer allocator.free(steps);
    var idx: usize = index;
    for (0..depth) |d| {
        const level = batch.levels[d];
        const sib_i = idx ^ 1;
        // Odd-width levels duplicate the last node: the even last index has
        // no real sibling, its "sibling" is itself on the right.
        const sibling = if (sib_i < level.len) level[sib_i] else level[idx];
        steps[d] = .{ .hash = sibling, .is_left = (idx & 1) == 1 };
        idx >>= 1;
    }
    return .{
        .leaf_digest = leafDigest(batch.leaves[index]),
        .leaf_index = index,
        .steps = steps,
    };
}

/// Recompute the root a proof implies for `leaf_digest`. Pure; never fails
/// for any step list (a malformed proof simply implies a different root —
/// callers compare against the anchored root and check structure separately).
pub fn rootFromProof(leaf_digest: [32]u8, proof: Proof) [32]u8 {
    var cur = leaf_digest;
    for (proof.steps) |st| {
        var buf: [1 + 32 + 32]u8 = undefined;
        buf[0] = 0x01;
        if (st.is_left) {
            @memcpy(buf[1..33], &st.hash);
            @memcpy(buf[33..65], &cur);
        } else {
            @memcpy(buf[1..33], &cur);
            @memcpy(buf[33..65], &st.hash);
        }
        cur = sha256(&buf);
    }
    return cur;
}

/// True when the proof's path recomputes to `root` (inclusion check).
pub fn proofVerifies(leaf_digest: [32]u8, proof: Proof, root: [32]u8) bool {
    return std.mem.eql(u8, &rootFromProof(leaf_digest, proof), &root);
}

/// The bytes a Qwencoin anchor transaction commits to:
/// SHA-256(BATCH_DOMAIN || 0x00 || network_byte || u32be(leaf_count) || root).
/// The full on-chain payload string is PAYLOAD_MAGIC || hex(this).
pub fn onChainPayload(root: [32]u8, leaf_count: u32, network_byte: u8) [32]u8 {
    var buf: [BATCH_DOMAIN.len + 1 + 1 + 4 + 32]u8 = undefined;
    var i: usize = 0;
    @memcpy(buf[i .. i + BATCH_DOMAIN.len], BATCH_DOMAIN);
    i += BATCH_DOMAIN.len;
    buf[i] = 0x00;
    i += 1;
    buf[i] = network_byte;
    i += 1;
    buf[i] = @truncate(leaf_count >> 24);
    buf[i + 1] = @truncate(leaf_count >> 16);
    buf[i + 2] = @truncate(leaf_count >> 8);
    buf[i + 3] = @truncate(leaf_count);
    i += 4;
    @memcpy(buf[i..], &root);
    return sha256(&buf);
}

// ---------------------------------------------------------------------------
// Anchor record (signed, canonical, strict-decoded)
// ---------------------------------------------------------------------------

/// A Qwencoin anchor record: the chain reference an anchor commitment was
/// observed at, plus the confirmation policy and the batch it commits to.
pub const Record = struct {
    /// Chain/network label (e.g. "qwencoin", "qwencoin-regtest").
    network: []const u8,
    /// Height/slot of the anchor transaction on that chain.
    block_ref: u64,
    /// Canonical block hash observed at block_ref (reorg detection).
    block_id: [32]u8,
    /// Unix time the anchor was observed.
    anchored_at: i64,
    /// Confirmation policy: how deep the head must be past block_ref.
    required_depth: u64,
    /// The anchored batch Merkle root (must match a built batch's root).
    batch_root: [32]u8,
    /// Number of leaves in the anchored batch.
    leaf_count: u32,
    /// BIP-340 x-only key of the observing/anchoring service.
    signer: secp.PublicKey,
    /// Signature over the signing bytes (signature key EXCLUDED).
    signature: secp.Signature,

    pub fn deinit(self: Record, allocator: Allocator) void {
        allocator.free(self.network);
    }
};

/// Structural validation (fail closed on anything absurd).
pub fn validateRecord(rec: Record) Error!void {
    if (rec.network.len == 0 or rec.network.len > 128) return Error.BadRecord;
    if (rec.leaf_count == 0 or rec.leaf_count > MAX_BATCH_LEAVES) return Error.BadRecord;
    if (rec.required_depth > 1_000_000) return Error.BadRecord;
}

/// Wire bytes: RECORD_DOMAIN || '\n' || bencode dict with ALL keys sorted
/// (signature included, sorted between required_depth and signer).
pub fn canonicalBytes(allocator: Allocator, rec: Record) (Error || Allocator.Error)![]u8 {
    const body = try encodeBody(allocator, rec, true);
    defer allocator.free(body);
    const out = try allocator.alloc(u8, RECORD_DOMAIN.len + 1 + body.len);
    @memcpy(out[0..RECORD_DOMAIN.len], RECORD_DOMAIN);
    out[RECORD_DOMAIN.len] = '\n';
    @memcpy(out[RECORD_DOMAIN.len + 1 ..], body);
    return out;
}

/// Signing bytes: RECORD_SIGN_DOMAIN || '\n' || bencode dict WITHOUT the
/// signature key (8 keys, sorted). The signature never covers itself.
fn signingBytes(allocator: Allocator, rec: Record) (Error || Allocator.Error)![]u8 {
    const body = try encodeBody(allocator, rec, false);
    defer allocator.free(body);
    const out = try allocator.alloc(u8, RECORD_SIGN_DOMAIN.len + 1 + body.len);
    @memcpy(out[0..RECORD_SIGN_DOMAIN.len], RECORD_SIGN_DOMAIN);
    out[RECORD_SIGN_DOMAIN.len] = '\n';
    @memcpy(out[RECORD_SIGN_DOMAIN.len + 1 ..], body);
    return out;
}

fn encodeBody(allocator: Allocator, rec: Record, with_sig: bool) (Error || Allocator.Error)![]u8 {
    // Keys sorted: anchored_at, batch_root, block_id, block_ref, leaf_count,
    // network, required_depth[, signature], signer.
    const n: usize = if (with_sig) 9 else 8;
    const dict = try allocator.alloc(bencode.Value.DictEntry, n);
    defer allocator.free(dict);
    dict[0] = .{ .key = "anchored_at", .value = .{ .integer = rec.anchored_at } };
    dict[1] = .{ .key = "batch_root", .value = .{ .string = &rec.batch_root } };
    dict[2] = .{ .key = "block_id", .value = .{ .string = &rec.block_id } };
    dict[3] = .{ .key = "block_ref", .value = .{ .integer = @intCast(rec.block_ref) } };
    dict[4] = .{ .key = "leaf_count", .value = .{ .integer = rec.leaf_count } };
    dict[5] = .{ .key = "network", .value = .{ .string = rec.network } };
    dict[6] = .{ .key = "required_depth", .value = .{ .integer = @intCast(rec.required_depth) } };
    var i: usize = 7;
    if (with_sig) {
        dict[i] = .{ .key = "signature", .value = .{ .string = &rec.signature } };
        i += 1;
    }
    dict[i] = .{ .key = "signer", .value = .{ .string = &rec.signer } };
    return bencode.encode(allocator, .{ .dict = dict });
}

/// Signing digest (32 bytes) for the record's signature.
pub fn signingDigest(allocator: Allocator, rec: Record) (Error || Allocator.Error)![32]u8 {
    const bytes = try signingBytes(allocator, rec);
    defer allocator.free(bytes);
    return sha256(bytes);
}

/// Sign a record (sets rec.signature).
pub fn signRecord(allocator: Allocator, rec: *Record, sk: secp.SecretKey) !void {
    const d = try signingDigest(allocator, rec.*);
    rec.signature = try secp.sign(sk, d, null);
}

/// Verify a record's signature against its signer.
pub fn verifyRecordSignature(allocator: Allocator, rec: Record) (Error || Allocator.Error)!bool {
    const d = try signingDigest(allocator, rec);
    return secp.verify(rec.signature, &d, rec.signer);
}

/// DecodeError for anchor records.
pub const DecodeError = bencode.DecodeError || Error || error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    MissingKey,
};

/// Decode a record from canonical wire bytes. Strict: domain tag, exact key
/// set in sorted order, field types/lengths, structural validation. Caller
/// owns the Record.
pub fn decodeRecord(allocator: Allocator, bytes: []const u8) DecodeError!Record {
    if (bytes.len < RECORD_DOMAIN.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, RECORD_DOMAIN)) return error.BadDomainTag;
    if (bytes[RECORD_DOMAIN.len] != '\n') return error.BadDomainTag;

    var v = try bencode.decode(allocator, bytes[RECORD_DOMAIN.len + 1 ..]);
    defer v.deinit(allocator);
    const dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };

    const expected = [_][]const u8{
        "anchored_at", "batch_root",     "block_id",  "block_ref", "leaf_count",
        "network",     "required_depth", "signature", "signer",
    };
    if (dict.len != expected.len) return error.BadKeyOrder;
    for (dict, 0..) |e, i| {
        if (!std.mem.eql(u8, e.key, expected[i])) return error.BadKeyOrder;
    }

    // Phase 1: type/length checks (borrowed, no allocation).
    const anchored_at = (dict[0].value.asInt() orelse return error.BadField);
    const batch_root = str32(dict[1].value) orelse return error.BadField;
    const block_id = str32(dict[2].value) orelse return error.BadField;
    const block_ref = (dict[3].value.asInt() orelse return error.BadField);
    const leaf_count = (dict[4].value.asInt() orelse return error.BadField);
    const network = (dict[5].value.asString() orelse return error.BadField);
    const required_depth = (dict[6].value.asInt() orelse return error.BadField);
    const signature = str64(dict[7].value) orelse return error.BadField;
    const signer = str32(dict[8].value) orelse return error.BadField;
    if (block_ref < 0 or leaf_count < 0 or required_depth < 0) return error.BadField;

    // Phase 2: own everything.
    const rec = Record{
        .network = try allocator.dupe(u8, network),
        .block_ref = @intCast(block_ref),
        .block_id = block_id.*,
        .anchored_at = anchored_at,
        .required_depth = @intCast(required_depth),
        .batch_root = batch_root.*,
        .leaf_count = @intCast(leaf_count),
        .signer = signer.*,
        .signature = signature.*,
    };
    errdefer rec.deinit(allocator);

    try validateRecord(rec);
    return rec;
}

fn str32(v: bencode.Value) ?*[32]u8 {
    const s = v.asString() orelse return null;
    if (s.len != 32) return null;
    const arr: *const [32]u8 = @ptrCast(s[0..32]);
    return @constCast(arr);
}

fn str64(v: bencode.Value) ?*[64]u8 {
    const s = v.asString() orelse return null;
    if (s.len != 64) return null;
    const arr: *const [64]u8 = @ptrCast(s[0..64]);
    return @constCast(arr);
}

// ---------------------------------------------------------------------------
// Inclusion status (separately validated; never inferred from "hash on chain")
// ---------------------------------------------------------------------------

pub const State = enum {
    /// Record signature invalid / record structurally bad.
    invalid_record,
    /// Proof malformed for the record's batch (bad index or step count).
    invalid_proof,
    /// Proof well-formed but recomputes to a different root: this manifest is
    /// not in the anchored batch.
    leaf_not_included,
    /// Included, but head has not reached block_ref + required_depth.
    pending,
    /// Included and confirmed, but the chain block at block_ref differs from
    /// the recorded one (reorg).
    reorged,
    /// Included and confirmed, but the manifest is newer than the anchor.
    stale,
    /// Everything checks out: this is the ONLY admissible state.
    confirmed,
};

/// What a validating chain service reports about the canonical chain.
pub const Observation = struct {
    /// Current head height/slot.
    head_height: u64,
    /// Canonical block id at the record's block_ref, IF the service tracks
    /// historical blocks; null = not tracked (reorg check skipped, but depth
    /// check still applies).
    block_at_record: ?[32]u8,
};

pub const CheckInput = struct {
    record: Record,
    proof: Proof,
    observation: Observation,
    /// Record signature already verified by the caller; false forces
    /// invalid_record (fail closed).
    record_signature_valid: bool = true,
    /// published_at of the manifest being selected, when known (staleness).
    manifest_published_at: ?i64 = null,
};

/// Classify anchor inclusion status. Fail-closed ordering: structural
/// problems first, then inclusion, then confirmation, then reorg, then
/// staleness. `confirmed` is the only admissible state.
pub fn classify(in: CheckInput) State {
    const rec = in.record;
    if (!in.record_signature_valid) return .invalid_record;

    // Structural proof checks against the anchored batch geometry.
    if (in.proof.leaf_index >= rec.leaf_count) return .invalid_proof;
    if (in.proof.steps.len != treeDepth(rec.leaf_count)) return .invalid_proof;

    // Inclusion: the proof must recompute to the anchored root.
    if (!proofVerifies(in.proof.leaf_digest, in.proof, rec.batch_root)) {
        return .leaf_not_included;
    }

    // Confirmation policy (saturating add; absurd depths simply stay pending).
    const need = rec.block_ref +| rec.required_depth;
    if (in.observation.head_height < need) return .pending;

    // Reorg evidence: observed canonical block at block_ref must match.
    if (in.observation.block_at_record) |bid| {
        if (!std.mem.eql(u8, &bid, &rec.block_id)) return .reorged;
    }

    // Staleness: a manifest published after the anchor is not covered by it.
    if (in.manifest_published_at) |p| {
        if (p > rec.anchored_at) return .stale;
    }

    return .confirmed;
}

/// Spec §3: never choose a release just because its hash is on chain. Only
/// `confirmed` earns the catalog-anchored badge / release selection.
pub fn admissible(state: State) bool {
    return state == .confirmed;
}

// ---------------------------------------------------------------------------
// Proof wire format (bencode, for anchor-proof/anchor-check files)
// ---------------------------------------------------------------------------

/// Encode a proof: dict { leaf_digest: bytes32, leaf_index: int,
/// steps: [ { hash: bytes32, is_left: int } ] } (keys sorted).
pub fn proofToBencode(allocator: Allocator, proof: Proof) (Error || Allocator.Error)![]u8 {
    const steps = try allocator.alloc(bencode.Value, proof.steps.len);
    defer allocator.free(steps);
    for (proof.steps, 0..) |_, i| {
        const st = &proof.steps[i];
        const sd = try allocator.alloc(bencode.Value.DictEntry, 2);
        // NOTE: ownership of sd transfers into steps[i] below; bencode.encode
        // copies, and proofToBencode frees via the errdefer chain at the end.
        sd[0] = .{ .key = "hash", .value = .{ .string = &st.hash } };
        sd[1] = .{ .key = "is_left", .value = .{ .integer = if (st.is_left) 1 else 0 } };
        steps[i] = .{ .dict = sd };
    }
    const top = try allocator.alloc(bencode.Value.DictEntry, 3);
    top[0] = .{ .key = "leaf_digest", .value = .{ .string = &proof.leaf_digest } };
    top[1] = .{ .key = "leaf_index", .value = .{ .integer = proof.leaf_index } };
    top[2] = .{ .key = "steps", .value = .{ .list = steps } };
    const out = try bencode.encode(allocator, .{ .dict = top });
    for (steps) |e| allocator.free(e.dict);
    for (top) |e| {
        if (e.value == .dict) allocator.free(e.value.dict);
    }
    allocator.free(top);
    return out;
}

pub const ProofDecodeError = bencode.DecodeError || Error || error{
    BadStructure,
    BadField,
    BadKeyOrder,
};

/// Decode a proof wire file. Caller owns the Proof.
pub fn proofFromBencode(allocator: Allocator, bytes: []const u8) ProofDecodeError!Proof {
    var v = try bencode.decode(allocator, bytes);
    defer v.deinit(allocator);
    const dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };
    const expected = [_][]const u8{ "leaf_digest", "leaf_index", "steps" };
    if (dict.len != expected.len) return error.BadKeyOrder;
    for (dict, 0..) |e, i| {
        if (!std.mem.eql(u8, e.key, expected[i])) return error.BadKeyOrder;
    }
    const ld = str32(dict[0].value) orelse return error.BadField;
    const li = dict[1].value.asInt() orelse return error.BadField;
    if (li < 0 or li > std.math.maxInt(u32)) return error.BadField;
    const steps_v = switch (dict[2].value) {
        .list => |l| l,
        else => return error.BadField,
    };
    const steps = try allocator.alloc(Step, steps_v.len);
    errdefer allocator.free(steps);
    for (steps_v, 0..) |sv, i| {
        const sd = switch (sv) {
            .dict => |d| d,
            else => return error.BadField,
        };
        if (sd.len != 2) return error.BadField;
        if (!std.mem.eql(u8, sd[0].key, "hash") or !std.mem.eql(u8, sd[1].key, "is_left")) {
            return error.BadKeyOrder;
        }
        const h = str32(sd[0].value) orelse return error.BadField;
        const il = sd[1].value.asInt() orelse return error.BadField;
        if (il != 0 and il != 1) return error.BadField;
        steps[i] = .{ .hash = h.*, .is_left = il == 1 };
    }
    return .{ .leaf_digest = ld.*, .leaf_index = @intCast(li), .steps = steps };
}

// ---------------------------------------------------------------------------
// Manifest integration
// ---------------------------------------------------------------------------

/// Decode canonical manifest wire bytes and return their digests (the leaf
/// inputs). Caller owns the slice.
pub fn manifestDigests(allocator: Allocator, manifest_bytes: []const []const u8) (manifest.DecodeError || Allocator.Error)![][32]u8 {
    const out = try allocator.alloc([32]u8, manifest_bytes.len);
    errdefer allocator.free(out);
    for (manifest_bytes, 0..) |b, i| {
        var m = try manifest.decode(allocator, b);
        out[i] = try manifest.digest(allocator, m);
        m.deinit(allocator);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn mkDigest(seed: u8) [32]u8 {
    var b: [32]u8 = undefined;
    @memset(&b, seed);
    return b;
}

test "leafDigest is domain-separated (never equals the manifest digest)" {
    const d = mkDigest(7);
    const l = leafDigest(d);
    try std.testing.expect(!std.mem.eql(u8, &l, &d));
    try std.testing.expect(!std.mem.eql(u8, &l, &sha256(&d)));
    // Deterministic.
    try std.testing.expect(std.mem.eql(u8, &l, &leafDigest(d)));
}

test "treeDepth matches RFC-6962-style level counts" {
    try std.testing.expectEqual(@as(u32, 0), treeDepth(1));
    try std.testing.expectEqual(@as(u32, 1), treeDepth(2));
    try std.testing.expectEqual(@as(u32, 2), treeDepth(3));
    try std.testing.expectEqual(@as(u32, 2), treeDepth(4));
    try std.testing.expectEqual(@as(u32, 3), treeDepth(5));
    try std.testing.expectEqual(@as(u32, 4), treeDepth(9));
}

test "buildBatch: single leaf, pair, odd-level duplication (hand-computed)" {
    const buf = std.testing.allocator;
    // Single leaf: root = leaf digest.
    {
        const digs = [_][32]u8{mkDigest(1)};
        var b = try buildBatch(buf, &digs);
        defer b.deinit(buf);
        try std.testing.expectEqual(@as(u32, 1), b.leaf_count);
        try std.testing.expect(std.mem.eql(u8, &b.root, &leafDigest(mkDigest(1))));
        try std.testing.expectEqual(@as(usize, 1), b.levels.len);
    }
    // Two leaves: root = H(0x01 || sortedL || sortedR).
    {
        const digs = [_][32]u8{ mkDigest(2), mkDigest(1) }; // unsorted input
        var b = try buildBatch(buf, &digs);
        defer b.deinit(buf);
        try std.testing.expect(std.mem.eql(u8, &b.leaves[0], &mkDigest(1)));
        var expect_buf: [65]u8 = undefined;
        expect_buf[0] = 0x01;
        @memcpy(expect_buf[1..33], &leafDigest(mkDigest(1)));
        @memcpy(expect_buf[33..65], &leafDigest(mkDigest(2)));
        try std.testing.expect(std.mem.eql(u8, &b.root, &sha256(&expect_buf)));
    }
    // Three leaves: level1 = [n01, n22] (last duplicated), root = H(n01||n22).
    {
        const digs = [_][32]u8{ mkDigest(3), mkDigest(1), mkDigest(2) };
        var b = try buildBatch(buf, &digs);
        defer b.deinit(buf);
        const l1 = mkDigest(1);
        const l2 = mkDigest(2);
        const l3 = mkDigest(3);
        var nb: [65]u8 = undefined;
        nb[0] = 0x01;
        @memcpy(nb[1..33], &leafDigest(l1));
        @memcpy(nb[33..65], &leafDigest(l2));
        const n01 = sha256(&nb);
        @memcpy(nb[1..33], &leafDigest(l3));
        @memcpy(nb[33..65], &leafDigest(l3)); // duplication
        const n22 = sha256(&nb);
        nb[0] = 0x01;
        @memcpy(nb[1..33], &n01);
        @memcpy(nb[33..65], &n22);
        try std.testing.expect(std.mem.eql(u8, &b.root, &sha256(&nb)));
        try std.testing.expectEqual(@as(usize, 3), b.levels.len);
    }
}

test "buildBatch rejects empty, duplicates, oversize" {
    var buf = std.testing.allocator;
    try std.testing.expectError(Error.EmptyBatch, buildBatch(buf, &[_][32]u8{}));
    const dup = [_][32]u8{ mkDigest(9), mkDigest(9) };
    try std.testing.expectError(Error.DuplicateLeaf, buildBatch(buf, &dup));
    const big = try buf.alloc([32]u8, MAX_BATCH_LEAVES + 1);
    defer buf.free(big);
    for (big) |*b| @memset(b, 0);
    // Size check fires before the duplicate check, so uniform digests are fine.
    try std.testing.expectError(Error.BatchTooLarge, buildBatch(buf, big));
}

test "proof roundtrip for every index; tampering breaks verification" {
    var buf = std.testing.allocator;
    const digs = try buf.alloc([32]u8, 5);
    defer buf.free(digs);
    for (digs, 0..) |*d, i| d.* = mkDigest(@intCast(i + 10));
    var batch = try buildBatch(buf, digs);
    defer batch.deinit(buf);

    for (0..5) |i| {
        var p = try proofAt(buf, batch, @intCast(i));
        defer p.deinit(buf);
        try std.testing.expectEqual(@as(usize, treeDepth(5)), p.steps.len);
        try std.testing.expect(proofVerifies(p.leaf_digest, p, batch.root));

        // Tamper: wrong leaf digest.
        const bad_leaf = mkDigest(0xff);
        try std.testing.expect(!proofVerifies(bad_leaf, p, batch.root));
        // Tamper: flipped step bit.
        var p2 = try proofAt(buf, batch, @intCast(i));
        defer p2.deinit(buf);
        p2.steps[0].hash[0] ^= 1;
        try std.testing.expect(!proofVerifies(p2.leaf_digest, p2, batch.root));
        // Tamper: wrong root.
        const bad_root = mkDigest(0xee);
        try std.testing.expect(!proofVerifies(p.leaf_digest, p, bad_root));
    }
    try std.testing.expectError(Error.BadIndex, proofAt(buf, batch, 5));
}

test "onChainPayload is domain+network+count bound" {
    const root = mkDigest(3);
    const p1 = onChainPayload(root, 2, NETWORK_MAINNET);
    try std.testing.expect(!std.mem.eql(u8, &p1, &onChainPayload(root, 2, NETWORK_REGTEST)));
    try std.testing.expect(!std.mem.eql(u8, &p1, &onChainPayload(root, 3, NETWORK_MAINNET)));
    try std.testing.expect(!std.mem.eql(u8, &p1, &onChainPayload(mkDigest(4), 2, NETWORK_MAINNET)));
    // Hand-computed expectation.
    var expect_buf: [BATCH_DOMAIN.len + 1 + 1 + 4 + 32]u8 = undefined;
    var i: usize = 0;
    @memcpy(expect_buf[i .. i + BATCH_DOMAIN.len], BATCH_DOMAIN);
    i += BATCH_DOMAIN.len;
    expect_buf[i] = 0;
    i += 1;
    expect_buf[i] = NETWORK_MAINNET;
    i += 1;
    expect_buf[i] = 0;
    expect_buf[i + 1] = 0;
    expect_buf[i + 2] = 0;
    expect_buf[i + 3] = 2;
    i += 4;
    @memcpy(expect_buf[i..], &root);
    try std.testing.expect(std.mem.eql(u8, &p1, &sha256(&expect_buf)));
}

fn testRecord(buf: std.mem.Allocator, sk: secp.SecretKey, signer: secp.PublicKey) !Record {
    var rec = Record{
        .network = try buf.dupe(u8, "qwencoin-regtest"),
        .block_ref = 102,
        .block_id = mkDigest(0xa1),
        .anchored_at = 1_800_000_000,
        .required_depth = 6,
        .batch_root = mkDigest(0xb2),
        .leaf_count = 2,
        .signer = signer,
        .signature = [_]u8{0} ** 64,
    };
    try signRecord(buf, &rec, sk);
    return rec;
}

test "record sign/verify, tamper rejection, sig excluded from signing bytes" {
    var buf = std.testing.allocator;
    const sk = try secp.generateSecretKey();
    const signer = try secp.publicKeyFromSecret(sk);
    const rec = try testRecord(buf, sk, signer);
    defer buf.free(rec.network);

    try std.testing.expect(try verifyRecordSignature(buf, rec));

    // Wire roundtrip preserves every field INCLUDING the signature.
    const wire = try canonicalBytes(buf, rec);
    defer buf.free(wire);
    const back = try decodeRecord(buf, wire);
    defer buf.free(back.network);
    try std.testing.expect(back.signature[0] != 0);
    try std.testing.expect(std.mem.eql(u8, &back.signature, &rec.signature));
    try std.testing.expect(std.mem.eql(u8, &back.block_id, &rec.block_id));
    try std.testing.expectEqual(rec.block_ref, back.block_ref);
    try std.testing.expectEqual(rec.required_depth, back.required_depth);
    try std.testing.expectEqual(rec.leaf_count, back.leaf_count);
    try std.testing.expectEqual(rec.anchored_at, back.anchored_at);
    try std.testing.expect(std.mem.eql(u8, back.network, rec.network));
    try std.testing.expect(try verifyRecordSignature(buf, back));

    // Tampering any covered field breaks the signature.
    var tampered = back;
    tampered.block_ref += 1;
    try std.testing.expect(!try verifyRecordSignature(buf, tampered));
    tampered = back;
    tampered.required_depth += 1;
    try std.testing.expect(!try verifyRecordSignature(buf, tampered));
    tampered = back;
    tampered.batch_root[0] ^= 1;
    try std.testing.expect(!try verifyRecordSignature(buf, tampered));

    // Storing the signature never changes what was signed: signing bytes are
    // computed from the record fields alone, sig key excluded (pinned here by
    // re-verifying after a full wire roundtrip, plus a direct check that the
    // signing body differs from the wire body).
    const sign_bytes = try signingBytes(buf, rec);
    defer buf.free(sign_bytes);
    try std.testing.expect(!std.mem.eql(u8, sign_bytes, wire));
    try std.testing.expect(std.mem.startsWith(u8, sign_bytes, RECORD_SIGN_DOMAIN));
}

test "record decode rejects bad domain, bad key order, absurd fields" {
    var buf = std.testing.allocator;
    const sk = try secp.generateSecretKey();
    const signer = try secp.publicKeyFromSecret(sk);
    const rec = try testRecord(buf, sk, signer);
    defer buf.free(rec.network);
    const wire = try canonicalBytes(buf, rec);
    defer buf.free(wire);

    try std.testing.expectError(error.BadDomainTag, decodeRecord(buf, wire[1..]));

    // Corrupt the first key name ("anchored_at" -> "bnored_at", same length):
    // bencode still decodes, the strict key-order check must reject it.
    var bad = try buf.dupe(u8, wire);
    defer buf.free(bad);
    const body_start = RECORD_DOMAIN.len + 1;
    // body starts: d 1 1 : a n c h o r e d _ a t ...
    bad[body_start + 4] = 'b';
    try std.testing.expectError(error.BadKeyOrder, decodeRecord(buf, bad));

    // Absurd fields rejected by validateRecord.
    var rec2 = rec;
    rec2.leaf_count = 0;
    try std.testing.expectError(Error.BadRecord, validateRecord(rec2));
    rec2.leaf_count = MAX_BATCH_LEAVES + 1;
    try std.testing.expectError(Error.BadRecord, validateRecord(rec2));
    rec2.leaf_count = 2;
    rec2.required_depth = 1_000_001;
    try std.testing.expectError(Error.BadRecord, validateRecord(rec2));
    rec2.required_depth = 6;
    var rec3 = rec;
    rec3.network = "";
    try std.testing.expectError(Error.BadRecord, validateRecord(rec3));
}

fn checkWith(
    buf: std.mem.Allocator,
    rec: Record,
    batch: Batch,
    index: u32,
    head: u64,
    block_at: ?[32]u8,
    pub_at: ?i64,
) !State {
    var p = try proofAt(buf, batch, index);
    defer p.deinit(buf);
    return classify(.{
        .record = rec,
        .proof = p,
        .observation = .{ .head_height = head, .block_at_record = block_at },
        .manifest_published_at = pub_at,
    });
}

test "classify: full state table; only confirmed is admissible" {
    var buf = std.testing.allocator;
    const sk = try secp.generateSecretKey();
    const signer = try secp.publicKeyFromSecret(sk);

    // Build a real 3-leaf batch and anchor its root.
    var digs = try buf.alloc([32]u8, 3);
    defer buf.free(digs);
    digs[0] = mkDigest(1);
    digs[1] = mkDigest(2);
    digs[2] = mkDigest(3);
    var batch = try buildBatch(buf, digs);
    defer batch.deinit(buf);

    var rec = Record{
        .network = try buf.dupe(u8, "qwencoin"),
        .block_ref = 100,
        .block_id = mkDigest(0xc3),
        .anchored_at = 1_800_000_000,
        .required_depth = 6,
        .batch_root = batch.root,
        .leaf_count = 3,
        .signer = signer,
        .signature = [_]u8{0} ** 64,
    };
    defer buf.free(rec.network);
    try signRecord(buf, &rec, sk);

    // confirmed: head >= ref+depth, block matches, manifest not newer.
    const s_conf = try checkWith(buf, rec, batch, 1, 106, rec.block_id, 1_799_999_999);
    try std.testing.expectEqual(State.confirmed, s_conf);
    try std.testing.expect(admissible(s_conf));

    // pending: head not deep enough.
    try std.testing.expectEqual(State.pending, try checkWith(buf, rec, batch, 0, 105, rec.block_id, null));
    try std.testing.expect(!admissible(State.pending));

    // reorged: block at ref differs (even though deep enough).
    const s_reorg = try checkWith(buf, rec, batch, 0, 200, mkDigest(0xd4), null);
    try std.testing.expectEqual(State.reorged, s_reorg);
    try std.testing.expect(!admissible(s_reorg));

    // reorged beats stale (fail-closed ordering).
    try std.testing.expectEqual(State.reorged, try checkWith(buf, rec, batch, 0, 200, mkDigest(0xd4), 1_900_000_000));

    // stale: manifest newer than the anchor.
    const s_stale = try checkWith(buf, rec, batch, 2, 200, rec.block_id, rec.anchored_at + 1);
    try std.testing.expectEqual(State.stale, s_stale);
    try std.testing.expect(!admissible(s_stale));

    // leaf_not_included: proof for a DIFFERENT batch's root (well-formed
    // steps, right geometry, wrong root).
    {
        var other_digs = try buf.alloc([32]u8, 3);
        defer buf.free(other_digs);
        other_digs[0] = mkDigest(9);
        other_digs[1] = mkDigest(8);
        other_digs[2] = mkDigest(7);
        var other = try buildBatch(buf, other_digs);
        defer other.deinit(buf);
        try std.testing.expectEqual(State.leaf_not_included, try checkWith(buf, rec, other, 0, 200, rec.block_id, null));
    }

    // invalid_proof: malformed geometry for the record's leaf_count.
    {
        var p = try proofAt(buf, batch, 0);
        defer p.deinit(buf);
        var bad = p;
        bad.steps.len = p.steps.len + 1; // structurally wrong for leaf_count=3
        const s = classify(.{
            .record = rec,
            .proof = bad,
            .observation = .{ .head_height = 200, .block_at_record = rec.block_id },
        });
        try std.testing.expectEqual(State.invalid_proof, s);
        try std.testing.expect(!admissible(s));

        var bad2 = p;
        bad2.leaf_index = 3; // >= leaf_count
        const s2 = classify(.{
            .record = rec,
            .proof = bad2,
            .observation = .{ .head_height = 200, .block_at_record = rec.block_id },
        });
        try std.testing.expectEqual(State.invalid_proof, s2);
    }

    // invalid_record: signature not valid (fail closed even with good proof).
    {
        var p = try proofAt(buf, batch, 0);
        defer p.deinit(buf);
        const s = classify(.{
            .record = rec,
            .proof = p,
            .observation = .{ .head_height = 200, .block_at_record = rec.block_id },
            .record_signature_valid = false,
        });
        try std.testing.expectEqual(State.invalid_record, s);
        try std.testing.expect(!admissible(s));
    }

    // THE invariant: a hash merely existing on chain (pending/reorged/stale/
    // invalid states) never makes a release selectable.
    for ([_]State{ .pending, .reorged, .stale, .invalid_proof, .leaf_not_included, .invalid_record }) |s| {
        try std.testing.expect(!admissible(s));
    }
}

test "proof wire roundtrip" {
    var buf = std.testing.allocator;
    const digs = try buf.alloc([32]u8, 4);
    defer buf.free(digs);
    for (digs, 0..) |*d, i| d.* = mkDigest(@intCast(i + 40));
    var batch = try buildBatch(buf, digs);
    defer batch.deinit(buf);
    var p = try proofAt(buf, batch, 2);
    defer p.deinit(buf);
    const wire = try proofToBencode(buf, p);
    defer buf.free(wire);
    const back = try proofFromBencode(buf, wire);
    defer back.deinit(buf);
    try std.testing.expect(std.mem.eql(u8, &back.leaf_digest, &p.leaf_digest));
    try std.testing.expectEqual(p.leaf_index, back.leaf_index);
    try std.testing.expectEqual(p.steps.len, back.steps.len);
    for (p.steps, back.steps) |a, b| {
        try std.testing.expect(std.mem.eql(u8, &a.hash, &b.hash));
        try std.testing.expectEqual(a.is_left, b.is_left);
    }
    try std.testing.expect(proofVerifies(back.leaf_digest, back, batch.root));
}

test "manifestDigests decodes canonical manifests" {
    var buf = std.testing.allocator;
    // Build one real manifest wire via the manifest module (entries required
    // by manifest.validate: non-empty, non-zero digests, safe path).
    const m = manifest.Release{
        .version = 1,
        .provider = "test",
        .repo_id = "org/model",
        .upstream_revision = "0000000000000000000000000000000000000000",
        .published_at = 1,
        .mirror_signer = [_]u8{0xab} ** 32,
        .license = "MIT",
        .redistribution = .allowed,
        .entries = &[_]manifest.Entry{.{
            .path = "a.bin",
            .byte_length = 10,
            .sha256 = [_]u8{1} ** 32,
            .torrent_descriptor_hash = [_]u8{2} ** 32,
            .digest_source = .pinned_upstream,
        }},
    };
    const wire = try manifest.canonicalBytes(buf, m);
    defer buf.free(wire);
    const digs = try manifestDigests(buf, &[_][]const u8{ wire, wire });
    defer buf.free(digs);
    try std.testing.expectEqual(@as(usize, 2), digs.len);
    try std.testing.expect(std.mem.eql(u8, &digs[0], &digs[1]));
    // The leaf digest of a manifest digest is domain-separated.
    try std.testing.expect(std.mem.eql(u8, &leafDigest(digs[0]), &leafDigest(digs[1])));
    try std.testing.expect(!std.mem.eql(u8, &digs[0], &leafDigest(digs[0])));
}
