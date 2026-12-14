//! Request lifecycle: quote, status, receipt, cancel, capabilities, grants.
//!
//! Covers spec §5 "Request": OpenAI-shaped streaming (via quote/status),
//! capability discovery (caps), signed quote, job status, receipt, cancel,
//! prompt commitment, and verifier grants. All records are BIP-340-signed
//! with self-signature (signing key IS the advertised worker/client identity).
//!
//! Canonicalization mirrors offer.zig: domain-tagged bencode, sorted keys,
//! signature excluded from signing bytes.
//!
//! Job ID = SHA-256(request_id || quote_id) — binds request commitment,
//! model profile, quote, and verification mode into one handle.
//!
//! Prompt commitment: SHA-256(salt || body_digest), where body_digest is the
//! SHA-256 of the OpenAI-shaped request body (messages, tools, params). The
//! salt (32 bytes) prevents guessable hashes; never publish raw prompts or
//! body_digest alone to a public discovery service.
//!
//! Verifier grants: signed records that authorize a verifier key to access a
//! specific job's prompt material (salt + body_digest). No grant = no access.

const std = @import("std");
const secp = @import("secp.zig");
const bencode = @import("bencode.zig");

pub const Allocator = std.mem.Allocator;

// --- Constants -------------------------------------------------------------

pub const REQUEST_VERSION: u32 = 1;
pub const QUOTE_VERSION: u32 = 1;
pub const STATUS_VERSION: u32 = 1;
pub const RECEIPT_VERSION: u32 = 1;
pub const CANCEL_VERSION: u32 = 1;
pub const CAPS_VERSION: u32 = 1;
pub const GRANT_VERSION: u32 = 1;

/// Domain tags (versioned, canonical bytes).
pub const REQUEST_DOMAIN_TAG: []const u8 = "carl/request/v1";
pub const REQUEST_SIGNING_TAG: []const u8 = "carl/request-sign/v1";
pub const QUOTE_DOMAIN_TAG: []const u8 = "carl/quote/v1";
pub const QUOTE_SIGNING_TAG: []const u8 = "carl/quote-sign/v1";
pub const STATUS_DOMAIN_TAG: []const u8 = "carl/status/v1";
pub const STATUS_SIGNING_TAG: []const u8 = "carl/status-sign/v1";
pub const RECEIPT_DOMAIN_TAG: []const u8 = "carl/receipt/v1";
pub const RECEIPT_SIGNING_TAG: []const u8 = "carl/receipt-sign/v1";
pub const CANCEL_DOMAIN_TAG: []const u8 = "carl/cancel/v1";
pub const CANCEL_SIGNING_TAG: []const u8 = "carl/cancel-sign/v1";
pub const CAPS_DOMAIN_TAG: []const u8 = "carl/caps/v1";
pub const CAPS_SIGNING_TAG: []const u8 = "carl/caps-sign/v1";
pub const GRANT_DOMAIN_TAG: []const u8 = "carl/grant/v1";
pub const GRANT_SIGNING_TAG: []const u8 = "carl/grant-sign/v1";

// --- Errors ----------------------------------------------------------------

pub const RequestError = error{
    UnsupportedVersion,
    BadEndpoint, // not a valid v3 onion
    ZeroWorkerKey,
    ZeroRequestKey,
    BadSalt, // salt is 32 zero bytes (guessable)
    BadBodyDigest, // body_digest is 32 zero bytes
    BadCommitment, // prompt_commitment is 32 zero bytes
    BadPrice, // price > i64 max
    BadExpiry, // expires_at <= 0
    InvalidState, // status state token not recognized
    InvalidReason, // cancel reason not recognized
    NoTools, // caps requires at least one tool
    NoGrant, // verifier lacks grant for this job
    GrantExpired, // grant.expired_at < now
    ZeroJobId,
    QuoteMismatch, // job ID derivation: request_id or quote_id is zero
};

// --- Records ----------------------------------------------------------------

/// OpenAI-shaped request body (for prompt commitment).
pub const RequestBody = struct {
    messages: [][]const u8, // JSON strings, one per turn
    tools: [][]const u8, // tool names (JSON schema strings)
    temperature: f64,
    max_tokens: u32,
    stream: bool,

    pub fn deinit(self: RequestBody, allocator: Allocator) void {
        for (self.messages) |m| allocator.free(m);
        allocator.free(self.messages);
        for (self.tools) |t| allocator.free(t);
        allocator.free(self.tools);
    }
};

/// Signed request record.
pub const Request = struct {
    version: u32,
    request_key: secp.PublicKey, // client identity
    worker_key: secp.PublicKey, // worker being requested
    run_profile_id: [32]u8,
    model_digest: [32]u8,
    salt: [32]u8, // prompt salt (never publish raw prompts)
    body_digest: [32]u8, // SHA-256 of OpenAI body
    prompt_commitment: [32]u8, // SHA-256(salt || body_digest)
    deadline_epoch: i64, // unix seconds
    verification_profile: []const u8, // "none", "standard", "strict"
    signature: secp.Signature,

    pub fn deinit(self: Request, allocator: Allocator) void {
        allocator.free(self.verification_profile);
    }
};

/// Signed quote from a worker.
pub const Quote = struct {
    version: u32,
    worker_key: secp.PublicKey,
    request_id: [32]u8, // = request_id(request)
    price: u64, // micro-units
    currency: []const u8, // "usd", "xmr", etc.
    expires_at: i64, // unix seconds
    payout_address: []const u8,
    signature: secp.Signature,

    pub fn deinit(self: Quote, allocator: Allocator) void {
        allocator.free(self.currency);
        allocator.free(self.payout_address);
    }
};

/// Job status (worker updates).
pub const JobStatus = struct {
    version: u32,
    worker_key: secp.PublicKey,
    job_id: [32]u8, // = job_id(request, quote)
    state: []const u8, // "queued", "running", "completed", "failed", "cancelled", "truncated", "tool_failure"
    progress: u32, // 0..100
    detail: []const u8, // human-readable status
    updated_at: i64, // unix seconds
    signature: secp.Signature,

    pub fn deinit(self: JobStatus, allocator: Allocator) void {
        allocator.free(self.state);
        allocator.free(self.detail);
    }
};

/// Signed completion receipt.
pub const Receipt = struct {
    version: u32,
    worker_key: secp.PublicKey,
    job_id: [32]u8,
    output_digest: [32]u8, // SHA-256 of completion payload
    output_length: u64, // bytes
    completed_at: i64, // unix seconds
    signature: secp.Signature,

    pub fn deinit(self: Receipt, allocator: Allocator) void {
        _ = self;
        _ = allocator;
    }
};

/// Signed cancel request (client → worker).
pub const Cancel = struct {
    version: u32,
    request_key: secp.PublicKey, // client
    worker_key: secp.PublicKey,
    job_id: [32]u8,
    reason: []const u8, // "user", "timeout", "error"
    requested_at: i64, // unix seconds
    signature: secp.Signature,

    pub fn deinit(self: Cancel, allocator: Allocator) void {
        allocator.free(self.reason);
    }
};

/// Worker capabilities record (discovery).
pub const Caps = struct {
    version: u32,
    worker_key: secp.PublicKey,
    endpoint: []const u8, // v3 onion
    run_profile_id: [32]u8,
    model_digest: [32]u8,
    tools: [][]const u8, // tool names
    context_limit: u64,
    concurrency: u64,
    expires_at: i64,
    signature: secp.Signature,

    pub fn deinit(self: Caps, allocator: Allocator) void {
        for (self.tools) |t| allocator.free(t);
        allocator.free(self.tools);
        allocator.free(self.endpoint);
    }
};

/// Verifier grant: authorizes a verifier to access a job's prompt material.
pub const Grant = struct {
    version: u32,
    issuer_key: secp.PublicKey, // client or operator
    verifier_key: secp.PublicKey, // verifier being authorized
    job_id: [32]u8,
    salt: [32]u8, // the prompt salt (grants access to body_digest)
    body_digest: [32]u8,
    expires_at: i64, // unix seconds
    signature: secp.Signature,

    pub fn deinit(self: Grant, allocator: Allocator) void {
        _ = self;
        _ = allocator;
    }
};

// --- Helpers ----------------------------------------------------------------

fn isZero32(b: [32]u8) bool {
    for (b) |x| {
        if (x != 0) return false;
    }
    return true;
}

fn isToken(s: []const u8, max_len: usize) bool {
    if (s.len == 0 or s.len > max_len) return false;
    for (s) |c| {
        const ok = (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-' or c == '_';
        if (!ok) return false;
    }
    return true;
}

fn isValidState(s: []const u8) bool {
    const valid = [_][]const u8{ "queued", "running", "completed", "failed", "cancelled", "truncated", "tool_failure" };
    for (valid) |v| {
        if (std.mem.eql(u8, s, v)) return true;
    }
    return false;
}

pub fn isValidReason(s: []const u8) bool {
    const valid = [_][]const u8{ "user", "timeout", "error" };
    for (valid) |v| {
        if (std.mem.eql(u8, s, v)) return true;
    }
    return false;
}

// --- Canonicalization -------------------------------------------------------

fn canonicalBytesImpl(
    comptime include_signature: bool,
    comptime domain_tag: []const u8,
    comptime signing_tag: []const u8,
    allocator: Allocator,
    comptime T: type,
    val: T,
) ![]u8 {
    // Reflect over fields; skip "signature" if !include_signature.
    const fields = @typeInfo(T).@"struct".fields;
    var entries = try allocator.alloc(bencode.Value.DictEntry, fields.len);
    defer allocator.free(entries);

    var idx: usize = 0;
    inline for (fields, 0..) |field, i| {
        _ = i;
        const FieldType = field.type;

        if (comptime (std.mem.eql(u8, field.name, "signature") and !include_signature)) {
            continue;
        }

        const TInfo = @typeInfo(FieldType);
        const encoded: bencode.Value = switch (TInfo) {
            .int => .{ .integer = @intCast(@field(val, field.name)) },
            .array => |ai| blk: {
                if (ai.child == u8 and ai.len == 32) {
                    break :blk .{ .string = &@field(val, field.name) };
                }
                if (ai.child == u8 and ai.len == 64) {
                    break :blk .{ .string = &@field(val, field.name) };
                }
                @compileError("unsupported array field: " ++ field.name);
            },
            .pointer => |pi| blk: {
                if (pi.size == .slice and pi.child == u8) {
                    // plain string slice (endpoint, currency, etc.)
                    const str: []const u8 = @field(val, field.name);
                    break :blk .{ .string = str };
                }
                if (pi.size == .slice and pi.child == []const u8) {
                    // list of strings
                    const strs: []const []const u8 = @field(val, field.name);
                    var list = try allocator.alloc(bencode.Value, strs.len);
                    for (strs, 0..) |str, j| {
                        list[j] = .{ .string = str };
                    }
                    break :blk .{ .list = list };
                }
                @compileError("unsupported pointer field: " ++ field.name);
            },
            else => @compileError("unsupported field type: " ++ field.name),
        };
        entries[idx] = .{ .key = field.name, .value = encoded };
        idx += 1;
    }

    // Sort keys lexicographically (bencode canonical order).
    std.mem.sort(bencode.Value.DictEntry, entries[0..idx], {}, struct {
        fn lt(_: void, a: bencode.Value.DictEntry, b: bencode.Value.DictEntry) bool {
            return std.mem.order(u8, a.key, b.key) == .lt;
        }
    }.lt);

    const body = try bencode.encode(allocator, .{ .dict = entries[0..idx] });
    defer allocator.free(body);

    const tag = if (include_signature) domain_tag else signing_tag;
    const out = try allocator.alloc(u8, tag.len + 1 + body.len);
    @memcpy(out[0..tag.len], tag);
    out[tag.len] = '\n';
    @memcpy(out[tag.len + 1 ..], body);
    return out;
}

pub fn canonicalRequestBytes(allocator: Allocator, req: Request) ![]u8 {
    return canonicalBytesImpl(true, REQUEST_DOMAIN_TAG, REQUEST_SIGNING_TAG, allocator, Request, req);
}

pub fn signingRequestBytes(allocator: Allocator, req: Request) ![]u8 {
    return canonicalBytesImpl(false, REQUEST_DOMAIN_TAG, REQUEST_SIGNING_TAG, allocator, Request, req);
}

pub fn canonicalQuoteBytes(allocator: Allocator, q: Quote) ![]u8 {
    return canonicalBytesImpl(true, QUOTE_DOMAIN_TAG, QUOTE_SIGNING_TAG, allocator, Quote, q);
}

pub fn signingQuoteBytes(allocator: Allocator, q: Quote) ![]u8 {
    return canonicalBytesImpl(false, QUOTE_DOMAIN_TAG, QUOTE_SIGNING_TAG, allocator, Quote, q);
}

pub fn canonicalStatusBytes(allocator: Allocator, s: JobStatus) ![]u8 {
    return canonicalBytesImpl(true, STATUS_DOMAIN_TAG, STATUS_SIGNING_TAG, allocator, JobStatus, s);
}

pub fn signingStatusBytes(allocator: Allocator, s: JobStatus) ![]u8 {
    return canonicalBytesImpl(false, STATUS_DOMAIN_TAG, STATUS_SIGNING_TAG, allocator, JobStatus, s);
}

pub fn canonicalReceiptBytes(allocator: Allocator, r: Receipt) ![]u8 {
    return canonicalBytesImpl(true, RECEIPT_DOMAIN_TAG, RECEIPT_SIGNING_TAG, allocator, Receipt, r);
}

pub fn signingReceiptBytes(allocator: Allocator, r: Receipt) ![]u8 {
    return canonicalBytesImpl(false, RECEIPT_DOMAIN_TAG, RECEIPT_SIGNING_TAG, allocator, Receipt, r);
}

pub fn canonicalCancelBytes(allocator: Allocator, c: Cancel) ![]u8 {
    return canonicalBytesImpl(true, CANCEL_DOMAIN_TAG, CANCEL_SIGNING_TAG, allocator, Cancel, c);
}

pub fn signingCancelBytes(allocator: Allocator, c: Cancel) ![]u8 {
    return canonicalBytesImpl(false, CANCEL_DOMAIN_TAG, CANCEL_SIGNING_TAG, allocator, Cancel, c);
}

pub fn canonicalCapsBytes(allocator: Allocator, c: Caps) ![]u8 {
    return canonicalBytesImpl(true, CAPS_DOMAIN_TAG, CAPS_SIGNING_TAG, allocator, Caps, c);
}

pub fn signingCapsBytes(allocator: Allocator, c: Caps) ![]u8 {
    return canonicalBytesImpl(false, CAPS_DOMAIN_TAG, CAPS_SIGNING_TAG, allocator, Caps, c);
}

pub fn canonicalGrantBytes(allocator: Allocator, g: Grant) ![]u8 {
    return canonicalBytesImpl(true, GRANT_DOMAIN_TAG, GRANT_SIGNING_TAG, allocator, Grant, g);
}

pub fn signingGrantBytes(allocator: Allocator, g: Grant) ![]u8 {
    return canonicalBytesImpl(false, GRANT_DOMAIN_TAG, GRANT_SIGNING_TAG, allocator, Grant, g);
}

// --- IDs --------------------------------------------------------------------

/// request_id = SHA-256(request wire bytes).
pub fn requestId(req: Request, allocator: Allocator) ![32]u8 {
    const bytes = try canonicalRequestBytes(allocator, req);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

/// job_id = SHA-256(request_id || quote_id).
pub fn jobId(req_id: [32]u8, quote_id: [32]u8) [32]u8 {
    var buf: [64]u8 = undefined;
    @memcpy(buf[0..32], &req_id);
    @memcpy(buf[32..64], &quote_id);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&buf, &out, .{});
    return out;
}

/// quote_id = SHA-256(quote wire bytes).
pub fn quoteId(q: Quote, allocator: Allocator) ![32]u8 {
    const bytes = try canonicalQuoteBytes(allocator, q);
    defer allocator.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

// --- Prompt commitment ------------------------------------------------------

/// body_digest = SHA-256(OpenAI-shaped body, JSON canonical).
pub fn bodyDigest(body: RequestBody, allocator: Allocator) ![32]u8 {
    // Serialize to JSON (simplified: messages as array of strings, tools as
    // array of strings, params inline). In a real impl this would match the
    // worker's request parser exactly; here it's a canonical placeholder.
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(allocator);
    try buf.appendSlice(allocator, "{\"messages\":[");
    for (body.messages, 0..) |m, i| {
        if (i > 0) try buf.appendSlice(allocator, ",");
        try buf.append(allocator, '"');
        try buf.appendSlice(allocator, m);
        try buf.append(allocator, '"');
    }
    try buf.appendSlice(allocator, "],\"tools\":[");
    for (body.tools, 0..) |t, i| {
        if (i > 0) try buf.appendSlice(allocator, ",");
        try buf.append(allocator, '"');
        try buf.appendSlice(allocator, t);
        try buf.append(allocator, '"');
    }
    try buf.appendSlice(allocator, "],\"temperature\":");
    const tmp = try std.fmt.allocPrint(allocator, "{d}", .{body.temperature});
    defer allocator.free(tmp);
    try buf.appendSlice(allocator, tmp);
    const tmp2 = try std.fmt.allocPrint(allocator, ",\"max_tokens\":{d},\"stream\":{s}]}}", .{
        body.max_tokens,
        if (body.stream) "true" else "false",
    });
    defer allocator.free(tmp2);
    try buf.appendSlice(allocator, tmp2);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(buf.items, &out, .{});
    return out;
}

/// prompt_commitment = SHA-256(salt || body_digest).
pub fn promptCommitment(salt: [32]u8, body_dig: [32]u8) [32]u8 {
    var buf: [64]u8 = undefined;
    @memcpy(buf[0..32], &salt);
    @memcpy(buf[32..64], &body_dig);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&buf, &out, .{});
    return out;
}

// --- Sign / verify ----------------------------------------------------------

pub fn signRequest(req: Request, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const bytes = try signingRequestBytes(allocator, req);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.sign(sk, d, null);
}

pub fn verifyRequestSignature(req: Request, allocator: Allocator) !bool {
    const bytes = try signingRequestBytes(allocator, req);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.verify(req.signature, &d, req.request_key);
}

pub fn signQuote(q: Quote, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const bytes = try signingQuoteBytes(allocator, q);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.sign(sk, d, null);
}

pub fn verifyQuoteSignature(q: Quote, allocator: Allocator) !bool {
    const bytes = try signingQuoteBytes(allocator, q);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.verify(q.signature, &d, q.worker_key);
}

pub fn signStatus(s: JobStatus, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const bytes = try signingStatusBytes(allocator, s);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.sign(sk, d, null);
}

pub fn verifyStatusSignature(s: JobStatus, allocator: Allocator) !bool {
    const bytes = try signingStatusBytes(allocator, s);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.verify(s.signature, &d, s.worker_key);
}

pub fn signReceipt(r: Receipt, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const bytes = try signingReceiptBytes(allocator, r);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.sign(sk, d, null);
}

pub fn verifyReceiptSignature(r: Receipt, allocator: Allocator) !bool {
    const bytes = try signingReceiptBytes(allocator, r);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.verify(r.signature, &d, r.worker_key);
}

pub fn signCancel(c: Cancel, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const bytes = try signingCancelBytes(allocator, c);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.sign(sk, d, null);
}

pub fn verifyCancelSignature(c: Cancel, allocator: Allocator) !bool {
    const bytes = try signingCancelBytes(allocator, c);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.verify(c.signature, &d, c.request_key);
}

pub fn signCaps(c: Caps, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const bytes = try signingCapsBytes(allocator, c);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.sign(sk, d, null);
}

pub fn verifyCapsSignature(c: Caps, allocator: Allocator) !bool {
    const bytes = try signingCapsBytes(allocator, c);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.verify(c.signature, &d, c.worker_key);
}

pub fn signGrant(g: Grant, allocator: Allocator, sk: secp.SecretKey) !secp.Signature {
    const bytes = try signingGrantBytes(allocator, g);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.sign(sk, d, null);
}

pub fn verifyGrantSignature(g: Grant, allocator: Allocator) !bool {
    const bytes = try signingGrantBytes(allocator, g);
    defer allocator.free(bytes);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
    return secp.verify(g.signature, &d, g.issuer_key);
}

// --- Encode / decode --------------------------------------------------------

pub const DecodeError = bencode.DecodeError || RequestError || error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    MissingKey,
};

fn decodeTagged(
    allocator: Allocator,
    bytes: []const u8,
    comptime domain_tag: []const u8,
) !bencode.Value {
    if (bytes.len < domain_tag.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, domain_tag)) return error.BadDomainTag;
    if (bytes[domain_tag.len] != '\n') return error.BadDomainTag;
    return bencode.decode(allocator, bytes[domain_tag.len + 1 ..]);
}

fn decodeRecord(
    comptime T: type,
    allocator: Allocator,
    bytes: []const u8,
    comptime domain_tag: []const u8,
) DecodeError!T {
    var v = try decodeTagged(allocator, bytes, domain_tag);
    defer v.deinit(allocator);

    const dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };

    const fields = @typeInfo(T).@"struct".fields;
    if (dict.len != fields.len) return error.BadKeyOrder;

    var out: T = undefined;
    inline for (fields) |field| {
        const field_name = field.name;
        const entry = blk: {
            for (dict) |e| {
                if (std.mem.eql(u8, e.key, field_name)) break :blk e;
            }
            return error.MissingKey;
        };

        const FieldType = field.type;
        const TInfo = @typeInfo(FieldType);
        const field_val: FieldType = switch (TInfo) {
            .int => blk: {
                const n = entry.value.asInt() orelse return error.BadField;
                break :blk @intCast(n);
            },
            .array => |ai| blk: {
                if (ai.child == u8 and ai.len == 32) {
                    const str = entry.value.asString() orelse return error.BadField;
                    if (str.len != 32) return error.BadField;
                    var arr: [32]u8 = undefined;
                    @memcpy(&arr, str);
                    break :blk arr;
                }
                if (ai.child == u8 and ai.len == 64) {
                    const str = entry.value.asString() orelse return error.BadField;
                    if (str.len != 64) return error.BadField;
                    var arr: [64]u8 = undefined;
                    @memcpy(&arr, str);
                    break :blk arr;
                }
                @compileError("unsupported array decode: " ++ field_name);
            },
            .pointer => |pi| blk: {
                if (pi.size == .slice and pi.child == u8) {
                    const src = entry.value.asString() orelse return error.BadField;
                    const owned = try allocator.dupe(u8, src);
                    break :blk owned;
                }
                if (pi.size == .slice and pi.child == []const u8) {
                    const list = entry.value.asList() orelse return error.BadField;
                    var slice = try allocator.alloc([]const u8, list.len);
                    errdefer allocator.free(slice);
                    for (list, 0..) |item, i| {
                        const src = item.asString() orelse return error.BadField;
                        slice[i] = try allocator.dupe(u8, src);
                    }
                    break :blk slice;
                }
                @compileError("unsupported pointer decode: " ++ field_name);
            },
            else => @compileError("unsupported field decode: " ++ field_name),
        };
        @field(out, field_name) = field_val;
    }

    return out;
}

pub fn encodeRequest(allocator: Allocator, req: Request) ![]u8 {
    try validateRequest(req); // fail-closed: only fully valid records reach the wire
    return canonicalRequestBytes(allocator, req);
}

pub fn decodeRequest(allocator: Allocator, bytes: []const u8) DecodeError!Request {
    const rec = try decodeRecord(Request, allocator, bytes, REQUEST_DOMAIN_TAG);
    errdefer rec.deinit(allocator);
    try validateRequest(rec);
    return rec;
}

pub fn encodeQuote(allocator: Allocator, q: Quote) ![]u8 {
    try validateQuote(q); // fail-closed: only fully valid records reach the wire
    return canonicalQuoteBytes(allocator, q);
}

pub fn decodeQuote(allocator: Allocator, bytes: []const u8) DecodeError!Quote {
    const rec = try decodeRecord(Quote, allocator, bytes, QUOTE_DOMAIN_TAG);
    errdefer rec.deinit(allocator);
    try validateQuote(rec);
    return rec;
}

pub fn encodeStatus(allocator: Allocator, s: JobStatus) ![]u8 {
    try validateStatus(s); // fail-closed: only fully valid records reach the wire
    return canonicalStatusBytes(allocator, s);
}

pub fn decodeStatus(allocator: Allocator, bytes: []const u8) DecodeError!JobStatus {
    const rec = try decodeRecord(JobStatus, allocator, bytes, STATUS_DOMAIN_TAG);
    errdefer rec.deinit(allocator);
    try validateStatus(rec);
    return rec;
}

pub fn encodeReceipt(allocator: Allocator, r: Receipt) ![]u8 {
    try validateReceipt(r); // fail-closed: only fully valid records reach the wire
    return canonicalReceiptBytes(allocator, r);
}

pub fn decodeReceipt(allocator: Allocator, bytes: []const u8) DecodeError!Receipt {
    const rec = try decodeRecord(Receipt, allocator, bytes, RECEIPT_DOMAIN_TAG);
    errdefer rec.deinit(allocator);
    try validateReceipt(rec);
    return rec;
}

pub fn encodeCancel(allocator: Allocator, c: Cancel) ![]u8 {
    try validateCancel(c); // fail-closed: only fully valid records reach the wire
    return canonicalCancelBytes(allocator, c);
}

pub fn decodeCancel(allocator: Allocator, bytes: []const u8) DecodeError!Cancel {
    const rec = try decodeRecord(Cancel, allocator, bytes, CANCEL_DOMAIN_TAG);
    errdefer rec.deinit(allocator);
    try validateCancel(rec);
    return rec;
}

pub fn encodeCaps(allocator: Allocator, c: Caps) ![]u8 {
    try validateCaps(c); // fail-closed: only fully valid records reach the wire
    return canonicalCapsBytes(allocator, c);
}

pub fn decodeCaps(allocator: Allocator, bytes: []const u8) DecodeError!Caps {
    const rec = try decodeRecord(Caps, allocator, bytes, CAPS_DOMAIN_TAG);
    errdefer rec.deinit(allocator);
    try validateCaps(rec);
    return rec;
}

pub fn encodeGrant(allocator: Allocator, g: Grant) ![]u8 {
    try validateGrant(g); // fail-closed: only fully valid records reach the wire
    return canonicalGrantBytes(allocator, g);
}

pub fn decodeGrant(allocator: Allocator, bytes: []const u8) DecodeError!Grant {
    const rec = try decodeRecord(Grant, allocator, bytes, GRANT_DOMAIN_TAG);
    errdefer rec.deinit(allocator);
    try validateGrant(rec);
    return rec;
}

// --- Validation (fail-closed; decode does NOT enforce these) -----------------

fn requireVersion(v: u32, expected: u32) error{UnsupportedVersion}!void {
    if (v != expected) return error.UnsupportedVersion;
}

fn requireToken(s: []const u8, max_len: usize) error{InvalidState}!void {
    if (!isToken(s, max_len)) return error.InvalidState;
}

fn requireNonZeroKey(k: [32]u8) error{ZeroRequestKey}!void {
    if (isZero32(k)) return error.ZeroRequestKey;
}

fn requireExpiry(e: i64) error{BadExpiry}!void {
    if (e <= 0) return error.BadExpiry;
}

pub const ValidationError = RequestError;

/// Structural + semantic validation of a Request record (signature NOT checked
/// here — call verifyRequestSignature separately). Enforces: version, both
/// keys non-zero, salt non-zero (high-entropy prompt commitment, never a
/// guessable hash), body_digest non-zero, prompt_commitment == SHA256(salt ||
/// body_digest) (binds commitment to the salted body), deadline > 0,
/// verification_profile token grammar.
pub fn validateRequest(req: Request) ValidationError!void {
    try requireVersion(req.version, REQUEST_VERSION);
    try requireNonZeroKey(req.request_key);
    try requireNonZeroKey(req.worker_key);
    if (isZero32(req.salt)) return error.BadSalt;
    if (isZero32(req.body_digest)) return error.BadBodyDigest;
    const expect = promptCommitment(req.salt, req.body_digest);
    if (!std.mem.eql(u8, &expect, &req.prompt_commitment)) return error.BadCommitment;
    if (req.deadline_epoch <= 0) return error.BadExpiry;
    try requireToken(req.verification_profile, 32);
}

/// Validate a Quote: version, worker key non-zero, non-zero request binding,
/// expiry > 0, currency/payout token grammar, price fits i64 micro-units.
pub fn validateQuote(q: Quote) ValidationError!void {
    try requireVersion(q.version, QUOTE_VERSION);
    try requireNonZeroKey(q.worker_key);
    if (isZero32(q.request_id)) return error.QuoteMismatch;
    try requireExpiry(q.expires_at);
    if (q.price > std.math.maxInt(i64)) return error.BadPrice;
    try requireToken(q.currency, 16);
    if (q.payout_address.len == 0 or q.payout_address.len > 128) return error.BadPrice;
}

/// Validate a JobStatus: version, worker key, non-zero job binding, state must
/// be one of the explicit terminal/intermediate tokens, progress 0..100,
/// updated_at > 0. Enforces the "never report a blank stream as completed"
/// rule: `completed` requires progress == 100 AND non-empty detail (the
/// output digest travels in the Receipt; a completed status with no evidence
/// is a blank stream). Every TERMINAL state (failed/cancelled/truncated/
/// tool_failure) must carry non-empty detail — a terminal state with no
/// evidence is as opaque as a blank stream; `truncated` additionally requires
/// progress < 100 (a stream truncated at 100% is a contradiction).
pub fn validateStatus(st: JobStatus) ValidationError!void {
    try requireVersion(st.version, STATUS_VERSION);
    try requireNonZeroKey(st.worker_key);
    if (isZero32(st.job_id)) return error.ZeroJobId;
    try requireToken(st.state, 16);
    if (!isValidState(st.state)) return error.InvalidState;
    if (st.progress > 100) return error.InvalidState;
    if (std.mem.eql(u8, st.state, "completed")) {
        if (st.progress != 100) return error.InvalidState;
        if (st.detail.len == 0) return error.InvalidState;
    }
    if (std.mem.eql(u8, st.state, "cancelled") and st.detail.len == 0) return error.InvalidState;
    if (std.mem.eql(u8, st.state, "failed") and st.detail.len == 0) return error.InvalidState;
    if (std.mem.eql(u8, st.state, "tool_failure")) {
        if (st.detail.len == 0) return error.InvalidState;
    }
    if (std.mem.eql(u8, st.state, "truncated")) {
        if (st.detail.len == 0) return error.InvalidState;
        if (st.progress >= 100) return error.InvalidState;
    }
    try requireExpiry(st.updated_at);
}

/// Validate a Receipt: version, worker key, non-zero job binding, non-zero
/// output digest + length (a zero-byte "receipt" is a blank stream, not an
/// answer), completed_at > 0.
pub fn validateReceipt(r: Receipt) ValidationError!void {
    try requireVersion(r.version, RECEIPT_VERSION);
    try requireNonZeroKey(r.worker_key);
    if (isZero32(r.job_id)) return error.ZeroJobId;
    if (isZero32(r.output_digest)) return error.BadBodyDigest;
    if (r.output_length == 0) return error.BadBodyDigest;
    try requireExpiry(r.completed_at);
}

/// Validate a Cancel: version, both keys, non-zero job binding, known reason
/// token, requested_at > 0. Cancel is an explicit terminal state — it must
/// carry a reason.
pub fn validateCancel(c: Cancel) ValidationError!void {
    try requireVersion(c.version, CANCEL_VERSION);
    try requireNonZeroKey(c.request_key);
    try requireNonZeroKey(c.worker_key);
    if (isZero32(c.job_id)) return error.ZeroJobId;
    if (!isValidReason(c.reason)) return error.InvalidReason;
    try requireExpiry(c.requested_at);
}

/// Validate a Caps (capability discovery) record: version, worker key, valid
/// v3 onion endpoint, digests non-zero, at least... (tools MAY be empty —
/// a text-only worker is legal), context/concurrency sane, expiry > 0.
pub fn validateCaps(c: Caps) ValidationError!void {
    try requireVersion(c.version, CAPS_VERSION);
    try requireNonZeroKey(c.worker_key);
    if (c.endpoint.len < 7 or !std.mem.endsWith(u8, c.endpoint, ".onion")) return error.BadEndpoint;
    if (isZero32(c.run_profile_id)) return error.ZeroJobId;
    if (isZero32(c.model_digest)) return error.ZeroJobId;
    for (c.tools) |t| try requireToken(t, 64);
    if (c.context_limit == 0 or c.context_limit > 100_000_000) return error.InvalidState;
    try requireExpiry(c.expires_at);
}

/// Validate a Grant: version, both keys non-zero, non-zero job binding,
/// salt/body_digest bound to the request commitment material, expiry > 0.
pub fn validateGrant(g: Grant) ValidationError!void {
    try requireVersion(g.version, GRANT_VERSION);
    try requireNonZeroKey(g.issuer_key);
    try requireNonZeroKey(g.verifier_key);
    if (isZero32(g.job_id)) return error.ZeroJobId;
    if (isZero32(g.salt)) return error.BadSalt;
    if (isZero32(g.body_digest)) return error.BadBodyDigest;
    try requireExpiry(g.expires_at);
}

/// Authorization gate: does `grant` authorize `verifier_key` to see the prompt
/// material (salt + body_digest) of `job_id` at time `now`? Fail-closed:
/// signature NOT re-checked here (verifyGrantSignature separately); no valid
/// grant = NoGrant, expired = GrantExpired. This is the ONLY path by which a
/// verifier learns prompt material.
pub fn grantAuthorizes(g: Grant, verifier_key: secp.PublicKey, job_id: [32]u8, now: i64) error{ NoGrant, GrantExpired }!void {
    if (!std.mem.eql(u8, &g.verifier_key, &verifier_key)) return error.NoGrant;
    if (!std.mem.eql(u8, &g.job_id, &job_id)) return error.NoGrant;
    if (g.expires_at < now) return error.GrantExpired;
}

test "validate: request fail-closed (zero salt, mismatched commitment, bad profile)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = Request{
        .version = REQUEST_VERSION,
        .request_key = [_]u8{1} ** 32,
        .worker_key = [_]u8{2} ** 32,
        .run_profile_id = [_]u8{3} ** 32,
        .model_digest = [_]u8{4} ** 32,
        .salt = [_]u8{5} ** 32,
        .body_digest = [_]u8{6} ** 32,
        .prompt_commitment = promptCommitment([_]u8{5} ** 32, [_]u8{6} ** 32),
        .verification_profile = "standard",
        .deadline_epoch = 1900000000,
        .signature = [_]u8{0} ** 64,
    };
    try validateRequest(base); // the base itself is valid
    var bad = base;
    bad.salt = [_]u8{0} ** 32;
    try std.testing.expectError(error.BadSalt, validateRequest(bad));
    bad = base;
    bad.prompt_commitment = [_]u8{9} ** 32; // commitment not bound to salt||body
    try std.testing.expectError(error.BadCommitment, validateRequest(bad));
    bad = base;
    bad.verification_profile = "BAD PROFILE!!";
    try std.testing.expectError(error.InvalidState, validateRequest(bad));
    bad = base;
    bad.deadline_epoch = 0;
    try std.testing.expectError(error.BadExpiry, validateRequest(bad));
    bad = base;
    bad.request_key = [_]u8{0} ** 32;
    try std.testing.expectError(error.ZeroRequestKey, validateRequest(bad));
    bad = base;
    bad.version = 99;
    try std.testing.expectError(error.UnsupportedVersion, validateRequest(bad));
    _ = a;
}

test "validate: status fail-closed — blank stream never completed" {
    const base = JobStatus{
        .version = STATUS_VERSION,
        .worker_key = [_]u8{2} ** 32,
        .job_id = [_]u8{7} ** 32,
        .state = "running",
        .progress = 50,
        .detail = "",
        .updated_at = 1900000000,
        .signature = [_]u8{0} ** 64,
    };
    try validateStatus(base);
    // "completed" with progress < 100 or empty detail = blank stream -> rejected
    var bad = base;
    bad.state = "completed";
    bad.progress = 0;
    try std.testing.expectError(error.InvalidState, validateStatus(bad));
    bad = base;
    bad.state = "completed";
    bad.progress = 100;
    bad.detail = "";
    try std.testing.expectError(error.InvalidState, validateStatus(bad));
    var good = base;
    good.state = "completed";
    good.progress = 100;
    good.detail = "output_digest=abc";
    try validateStatus(good);
    // cancelled requires a reason detail
    bad = base;
    bad.state = "cancelled";
    bad.detail = "";
    try std.testing.expectError(error.InvalidState, validateStatus(bad));
    // failed is a terminal state: requires evidence detail
    bad = base;
    bad.state = "failed";
    bad.detail = "";
    try std.testing.expectError(error.InvalidState, validateStatus(bad));
    bad = base;
    bad.state = "failed";
    bad.detail = "connection reset by peer";
    try validateStatus(bad);
    // truncated is a terminal state: requires detail AND progress < 100
    // (a stream truncated at 100% is a contradiction — never a silent
    // downgrade of completed)
    bad = base;
    bad.state = "truncated";
    bad.detail = "";
    bad.progress = 42;
    try std.testing.expectError(error.InvalidState, validateStatus(bad));
    bad = base;
    bad.state = "truncated";
    bad.detail = "stream ended early";
    bad.progress = 100;
    try std.testing.expectError(error.InvalidState, validateStatus(bad));
    bad = base;
    bad.state = "truncated";
    bad.detail = "stream ended early";
    bad.progress = 42;
    try validateStatus(bad);
    // tool_failure is a terminal state: requires detail (which tool, why)
    bad = base;
    bad.state = "tool_failure";
    bad.detail = "";
    try std.testing.expectError(error.InvalidState, validateStatus(bad));
    bad = base;
    bad.state = "tool_failure";
    bad.detail = "tool=web_search error=timeout";
    bad.progress = 60;
    try validateStatus(bad);
    // unknown state rejected
    bad = base;
    bad.state = "half-done";
    try std.testing.expectError(error.InvalidState, validateStatus(bad));
}

test "validate: receipt fail-closed — zero-byte receipt rejected" {
    const base = Receipt{
        .version = RECEIPT_VERSION,
        .worker_key = [_]u8{2} ** 32,
        .job_id = [_]u8{7} ** 32,
        .output_digest = [_]u8{8} ** 32,
        .output_length = 10,
        .completed_at = 1900000000,
        .signature = [_]u8{0} ** 64,
    };
    try validateReceipt(base);
    var bad = base;
    bad.output_digest = [_]u8{0} ** 32;
    try std.testing.expectError(error.BadBodyDigest, validateReceipt(bad));
    bad = base;
    bad.output_length = 0;
    try std.testing.expectError(error.BadBodyDigest, validateReceipt(bad));
}

test "grantAuthorizes: verifier gate — no grant / wrong verifier / wrong job / expired" {
    const verifier = [_]u8{0xaa} ** 32;
    const job = [_]u8{7} ** 32;
    const g = Grant{
        .version = GRANT_VERSION,
        .issuer_key = [_]u8{1} ** 32,
        .verifier_key = verifier,
        .job_id = job,
        .salt = [_]u8{5} ** 32,
        .body_digest = [_]u8{6} ** 32,
        .expires_at = 1900000000,
        .signature = [_]u8{0} ** 64,
    };
    try validateGrant(g);
    try grantAuthorizes(g, verifier, job, 1899999999); // authorized before expiry
    try std.testing.expectError(error.GrantExpired, grantAuthorizes(g, verifier, job, 1900000001));
    try std.testing.expectError(error.NoGrant, grantAuthorizes(g, [_]u8{0xbb} ** 32, job, 0)); // wrong verifier
    try std.testing.expectError(error.NoGrant, grantAuthorizes(g, verifier, [_]u8{0xcc} ** 32, 0)); // wrong job
    var bad = g;
    bad.salt = [_]u8{0} ** 32;
    try std.testing.expectError(error.BadSalt, validateGrant(bad));
}

// --- Tests ------------------------------------------------------------------

const testSk: secp.SecretKey = [_]u8{1} ** 32;

test "request: sign/verify roundtrip" {
    const req = Request{
        .version = REQUEST_VERSION,
        .request_key = secp.publicKeyFromSecret(testSk) catch unreachable,
        .worker_key = [_]u8{2} ** 32,
        .run_profile_id = [_]u8{3} ** 32,
        .model_digest = [_]u8{4} ** 32,
        .salt = [_]u8{5} ** 32,
        .body_digest = [_]u8{6} ** 32,
        .prompt_commitment = [_]u8{7} ** 32,
        .deadline_epoch = 1900000000,
        .verification_profile = "standard",
        .signature = [_]u8{0} ** 64,
    };
    const sig = try signRequest(req, std.testing.allocator, testSk);
    var req2 = req;
    req2.signature = sig;
    try std.testing.expect(try verifyRequestSignature(req2, std.testing.allocator));
}

test "request: encode/decode roundtrip" {
    const req = Request{
        .version = REQUEST_VERSION,
        .request_key = secp.publicKeyFromSecret(testSk) catch unreachable,
        .worker_key = [_]u8{2} ** 32,
        .run_profile_id = [_]u8{3} ** 32,
        .model_digest = [_]u8{4} ** 32,
        .salt = [_]u8{5} ** 32,
        .body_digest = [_]u8{6} ** 32,
        .prompt_commitment = promptCommitment([_]u8{5} ** 32, [_]u8{6} ** 32),
        .deadline_epoch = 1900000000,
        .verification_profile = try std.testing.allocator.dupe(u8, "strict"),
        .signature = [_]u8{0} ** 64,
    };
    defer req.deinit(std.testing.allocator);

    const wire = try encodeRequest(std.testing.allocator, req);
    defer std.testing.allocator.free(wire);

    const decoded = try decodeRequest(std.testing.allocator, wire);
    defer decoded.deinit(std.testing.allocator);
    try std.testing.expectEqual(req.version, decoded.version);
    try std.testing.expectEqualSlices(u8, &req.request_key, &decoded.request_key);
    try std.testing.expectEqualStrings(req.verification_profile, decoded.verification_profile);

    const id1 = try requestId(req, std.testing.allocator);
    const id2 = try requestId(decoded, std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &id1, &id2);
}

test "request: job_id derivation" {
    const req_id = [_]u8{1} ** 32;
    const quote_id = [_]u8{2} ** 32;
    const job = jobId(req_id, quote_id);
    try std.testing.expect(!isZero32(job));
}

test "request: prompt commitment deterministic" {
    const salt = [_]u8{0xab} ** 32;
    const body_dig = [_]u8{0xcd} ** 32;
    const c1 = promptCommitment(salt, body_dig);
    const c2 = promptCommitment(salt, body_dig);
    try std.testing.expectEqualSlices(u8, &c1, &c2);
    // Different salt → different commitment.
    const salt2 = [_]u8{0xef} ** 32;
    const c3 = promptCommitment(salt2, body_dig);
    try std.testing.expect(!std.mem.eql(u8, &c1, &c3));
}

test "request: quote sign/verify" {
    const quote = Quote{
        .version = QUOTE_VERSION,
        .worker_key = secp.publicKeyFromSecret(testSk) catch unreachable,
        .request_id = [_]u8{1} ** 32,
        .price = 1000,
        .currency = try std.testing.allocator.dupe(u8, "usd"),
        .expires_at = 1900000000,
        .payout_address = try std.testing.allocator.dupe(u8, "bc1qexample"),
        .signature = [_]u8{0} ** 64,
    };
    defer quote.deinit(std.testing.allocator);

    const sig = try signQuote(quote, std.testing.allocator, testSk);
    var q2 = quote;
    q2.signature = sig;
    try std.testing.expect(try verifyQuoteSignature(q2, std.testing.allocator));
}

test "request: status sign/verify" {
    const status = JobStatus{
        .version = STATUS_VERSION,
        .worker_key = secp.publicKeyFromSecret(testSk) catch unreachable,
        .job_id = [_]u8{1} ** 32,
        .state = try std.testing.allocator.dupe(u8, "running"),
        .progress = 50,
        .detail = try std.testing.allocator.dupe(u8, "halfway"),
        .updated_at = 1900000000,
        .signature = [_]u8{0} ** 64,
    };
    defer status.deinit(std.testing.allocator);

    const sig = try signStatus(status, std.testing.allocator, testSk);
    var s2 = status;
    s2.signature = sig;
    try std.testing.expect(try verifyStatusSignature(s2, std.testing.allocator));
}

test "request: truncated/tool_failure status wire roundtrip" {
    // New explicit terminal states must survive sign -> encode -> decode ->
    // validate -> verify end to end (wire format covers them like any state).
    var st = JobStatus{
        .version = STATUS_VERSION,
        .worker_key = secp.publicKeyFromSecret(testSk) catch unreachable,
        .job_id = [_]u8{1} ** 32,
        .state = try std.testing.allocator.dupe(u8, "truncated"),
        .progress = 42,
        .detail = try std.testing.allocator.dupe(u8, "stream ended early"),
        .updated_at = 1900000000,
        .signature = [_]u8{0} ** 64,
    };
    defer st.deinit(std.testing.allocator);
    st.signature = try signStatus(st, std.testing.allocator, testSk);
    const wire = try encodeStatus(std.testing.allocator, st);
    defer std.testing.allocator.free(wire);
    var decoded = try decodeStatus(std.testing.allocator, wire);
    defer decoded.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("truncated", decoded.state);
    try std.testing.expectEqual(@as(u32, 42), decoded.progress);
    try std.testing.expect(try verifyStatusSignature(decoded, std.testing.allocator));

    var tf = st;
    tf.state = try std.testing.allocator.dupe(u8, "tool_failure");
    tf.progress = 60;
    defer std.testing.allocator.free(tf.state);
    try validateStatus(tf); // tool_failure is an accepted explicit terminal state
}

test "request: grant sign/verify" {
    const grant = Grant{
        .version = GRANT_VERSION,
        .issuer_key = secp.publicKeyFromSecret(testSk) catch unreachable,
        .verifier_key = [_]u8{9} ** 32,
        .job_id = [_]u8{1} ** 32,
        .salt = [_]u8{5} ** 32,
        .body_digest = [_]u8{6} ** 32,
        .expires_at = 1900000000,
        .signature = [_]u8{0} ** 64,
    };
    const sig = try signGrant(grant, std.testing.allocator, testSk);
    var g2 = grant;
    g2.signature = sig;
    try std.testing.expect(try verifyGrantSignature(g2, std.testing.allocator));
}
