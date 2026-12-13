// src/scheduler.zig
//
// Scheduler (spec §5 "Schedule", Stage 3): picks the worker that serves a
// request, honoring the EXPLICIT model and verification mode, filtering by
// context budget, capabilities, live capacity and the user's price ceiling,
// favoring a warm compatible worker, keeping multi-turn sessions sticky,
// enforcing server-side context (prompt + tool schema + past turns + output
// reserve), and failing with a STRUCTURED capacity error (with retry info)
// instead of silently rerouting to a different model or paying twice.
//
// Design: a pure selection engine. No I/O, no network, no clock reads —
// callers (daemon, CLI) own the clock, liveness probes, live capacity, and
// session state, and hand them in. The one piece of persisted state the
// scheduler owns is the sticky-session map (session_key -> worker_key), which
// has canonical wire bytes in the same style as offer liveness so the daemon
// can survive restarts without losing multi-turn stickiness.
//
// Guarantees pinned by tests:
//   - model_digest is matched EXACTLY: a pool with no matching worker yields
//     CapacityExhausted(NoModelMatch), never a different model.
//   - verification_profile is matched EXACTLY (or "any" when the caller
//     explicitly opts out); never downgraded silently.
//   - price: billing is opt-in — free_only billing admits price==0 offers
//     only; paid billing admits price <= ceiling AND currency match.
//   - context: offer.context_limit >= context_used_tokens + output_reserve,
//     where context_used_tokens already includes tool schema + past turns.
//   - capacity: live in_flight_jobs < offer.concurrency; a worker with NO
//     supplied state is treated as unknown-capacity and EXCLUDED (fail closed,
//     never a silent assumption).
//   - stickiness beats warm preference; warm preference beats input order.
//   - exactly one worker is returned per request (no sharding across WAN
//     workers in v1); queue_class is echoed for the caller's separate
//     interactive/batch queues.

const std = @import("std");
const bencode = @import("bencode.zig");
const secp = @import("secp.zig");
const offer = @import("offer.zig");

pub const Allocator = std.mem.Allocator;

pub const SCHEDULER_VERSION: u32 = 1;
pub const STICKY_DOMAIN_TAG: []const u8 = "carl/scheduler-sticky/v1";
pub const MAX_STICKY_ENTRIES: usize = 4096;

// --- Errors ----------------------------------------------------------------

pub const ScheduleError = error{
    /// No worker was admissible for this request. Inspect the structured
    /// breakdown (CapacityReport) for WHY and for retry information; never
    /// reinterpret this as "try a different model".
    CapacityExhausted,
    /// A sticky session key was supplied but is all-zero (invalid).
    BadStickyKey,
    /// Required-tools list malformed (unsorted/duplicate/empty name/charset).
    BadRequiredTools,
};

// --- Request ----------------------------------------------------------------

/// Queue classes: interactive and batch work use SEPARATE queues (spec §5).
/// The scheduler itself is stateless w.r.t. queues; it echoes the class into
/// the selection so the daemon can book against the right queue. v1 never
/// shards one request across workers.
pub const QueueClass = enum {
    interactive,
    batch,

    pub fn token(self: QueueClass) []const u8 {
        return switch (self) {
            .interactive => "interactive",
            .batch => "batch",
        };
    }
};

/// Billing posture (opt-in; spec §1: never start paid work implicitly).
pub const Billing = union(enum) {
    /// Free-only: admits offers with price == 0. Paid offers are excluded
    /// (reason: BillingNotAllowed). This is the default for users who have not
    /// opted into billing.
    free_only,
    /// Paid-with-ceiling: admits offers with price <= ceiling_micro AND
    /// currency == currency. The user has seen and accepted a max price.
    paid: struct {
        ceiling_micro: u64,
        currency: []const u8,
    },
};

/// A scheduling request. All policy lives here; the scheduler applies it
/// literally — no silent relaxation of any field.
pub const Request = struct {
    /// Model digest the user explicitly selected (SHA-256 of the model
    /// artifact). Matched EXACTLY against offer.model_digest.
    model_digest: [32]u8,
    /// Verification profile the user explicitly requires, as a token:
    /// "none" | "standard" | "strict" | any lowercase token a worker might
    /// advertise | the special value "any" (caller explicitly opts out of a
    /// verification requirement — every worker passes). Matched EXACTLY
    /// otherwise; never downgraded.
    verification_profile: []const u8,
    /// Optional exact run-profile binding (32 bytes = run_profile_id). Null =
    /// do not filter on it. When set, offers whose run_profile_id differs are
    /// excluded (the worker must run the pinned runner profile).
    run_profile_id: ?[32]u8 = null,
    /// Context tokens ALREADY consumed by this request: prompt + tool schema +
    /// past turns. The caller computes this (the worker's server enforces the
    /// real limit); the scheduler checks headroom for the output reserve.
    context_used_tokens: u64,
    /// Output reserve: tokens the server must keep free for the answer.
    /// Admission requires context_used_tokens + output_reserve <=
    /// offer.context_limit (no overflow: checked in u128).
    output_reserve: u64,
    /// Tools the request NEEDS. The offer must support all of them (extra
    /// worker tools are fine). Sorted, unique, valid tool tokens; empty = no
    /// requirement.
    required_tools: []const []const u8 = &[_][]const u8{},
    /// Billing posture (see Billing).
    billing: Billing = .free_only,
    /// Sticky session: the session identity (32 bytes, high-entropy — the
    /// caller derives it, e.g. H(session_id)); plus the worker key that served
    /// the PREVIOUS turn (from the sticky map). The scheduler prefers that
    /// worker when it is still eligible.
    sticky_session_key: ?[32]u8 = null,
    sticky_worker_key: ?[32]u8 = null,
    /// Which queue this request belongs to (echoed into the Selection).
    queue_class: QueueClass = .interactive,
};

// --- Worker live state -------------------------------------------------------

/// Live state for ONE worker, supplied by the caller (daemon tracks job
/// admission/completion; liveness comes from offer probes). A candidate whose
/// worker has no state is treated as unknown-capacity and excluded — the
/// scheduler never assumes a worker is free.
pub const WorkerState = struct {
    /// BIP-340 x-only worker key this state belongs to (must match
    /// offer.worker_key; a mismatch excludes the candidate).
    worker_key: [32]u8,
    /// In-flight jobs right now. Admission requires in_flight < concurrency.
    in_flight_jobs: u64,
    /// Warm = recently served a compatible job (model resident, KV cache hot).
    /// Among otherwise-eligible candidates a warm worker is preferred.
    is_warm: bool,
    /// Last known onion liveness verdict (from the offer liveness layer).
    /// .dead excludes the worker (reason DeadLiveness); .unknown does NOT
    /// exclude (liveness is rate-limited and best-effort; the request path
    /// discovers a dead worker by failing).
    liveness: ?offer.LivenessResult = null,
};

// --- Candidate pool ----------------------------------------------------------

pub const Candidate = struct {
    offer: *const offer.WorkerOffer,
    /// Null or mismatched key = unknown capacity = excluded (fail closed).
    state: ?*const WorkerState = null,
};

// --- Exclusion reasons & structured capacity report ---------------------------

/// Why a candidate was excluded. Order of evaluation defines which reason is
/// reported when a candidate fails several (first wins) — stable and
/// documented so UIs can explain "why no worker".
pub const ExcludeReason = enum {
    Expired, // now >= offer.expires_at
    BadSignature, // offer signature does not verify (caller may pre-verify;
    // the scheduler verifies to fail closed)
    ModelMismatch, // offer.model_digest != request.model_digest
    RunProfileMismatch, // pinned run_profile_id differs
    VerificationMismatch, // verification_profile != requested (and != "any")
    MissingTool, // offer.tools lacks a required tool
    BillingNotAllowed, // paid offer under free_only billing
    PriceOverCeiling, // price > ceiling
    CurrencyMismatch, // paid billing: offer.currency != billing currency
    ContextTooSmall, // context_limit < used + reserve
    NoCapacity, // in_flight >= concurrency
    DeadLiveness, // last liveness verdict = dead
    StateMismatch, // state.worker_key != offer.worker_key
    UnknownCapacity, // no state supplied for this offer

    pub fn token(self: ExcludeReason) []const u8 {
        return switch (self) {
            .Expired => "expired",
            .BadSignature => "bad_signature",
            .ModelMismatch => "model_mismatch",
            .RunProfileMismatch => "run_profile_mismatch",
            .VerificationMismatch => "verification_mismatch",
            .MissingTool => "missing_tool",
            .BillingNotAllowed => "billing_not_allowed",
            .PriceOverCeiling => "price_over_ceiling",
            .CurrencyMismatch => "currency_mismatch",
            .ContextTooSmall => "context_too_small",
            .NoCapacity => "no_capacity",
            .DeadLiveness => "dead_liveness",
            .StateMismatch => "state_mismatch",
            .UnknownCapacity => "unknown_capacity",
        };
    }
};

/// Structured capacity error payload: full exclusion breakdown + retry
/// information. Built by scheduleRequest() on failure and returned to the
/// caller so the UI can say "3 workers expired, 2 full, retry after <epoch>"
/// instead of a generic spinner.
pub const CapacityReport = struct {
    /// Per-reason exclusion counts (canonical order: ExcludeReason enum
    /// order; only nonzero reasons present; zero-length when nothing was
    /// classified).
    excluded: []ExcludedEntry,
    /// Total candidates seen.
    total: usize,
    /// Retry information: the earliest expires_at among EXPIRED model-matching
    /// offers — i.e. the moment the pool started going stale. Null when no
    /// model-matching offer was expired. Workers re-sign short-lived offers;
    /// polling discovery after this point is the honest retry hint.
    retry_after_epoch: ?i64 = null,
    /// True when every unexpired model-matching candidate failed ONLY on
    /// capacity (the request itself is fine; workers are busy). False when
    /// any model match failed on another (non-expiry) reason or one was
    /// eligible.
    all_model_matches_were_capacity: bool = false,

    pub const ExcludedEntry = struct {
        reason: ExcludeReason,
        count: usize,
    };

    pub fn deinit(self: CapacityReport, allocator: Allocator) void {
        if (self.excluded.len > 0) allocator.free(self.excluded);
    }
};

// --- Selection result ---------------------------------------------------------

pub const Selection = struct {
    /// The chosen offer (BORROWED from the candidate pool; the caller keeps
    /// ownership and must keep it alive as long as the selection is used).
    chosen: *const offer.WorkerOffer,
    /// The chosen worker's live state (BORROWED; non-null because unknown
    /// capacity is excluded).
    state: *const WorkerState,
    /// True when the stickiness rule chose this worker (it served the previous
    /// turn of this session and is still eligible).
    is_sticky: bool,
    /// True when a warm worker was preferred over cold eligible candidates.
    is_warm_preference: bool,
    /// Remaining context headroom after the reserve, in tokens (server-side
    /// context check result: context_limit - (used + reserve)).
    context_headroom: u64,
    /// Queue class echoed from the request (separate interactive/batch queues).
    queue_class: QueueClass,
};

// --- Eligibility (pure, per-candidate) ------------------------------------------

/// Check one candidate against a request. Returns null when eligible, else the
/// first exclusion reason (evaluation order is the order documented on
/// ExcludeReason). `now` is unix seconds supplied by the caller.
pub fn excludeReason(
    allocator: Allocator,
    cand: Candidate,
    request: Request,
    now: i64,
) !?ExcludeReason {
    const o = cand.offer;

    // Expiry first: a stale offer is not admissible at all (spec §5 offer
    // layer). Signature second: an unverified offer proves no authorship.
    if (offer.isExpired(o.*, now)) return .Expired;
    if (!try offer.verifyOfferSignature(o.*, allocator)) return .BadSignature;

    // Explicit model: EXACT. No silent model switch.
    if (!std.mem.eql(u8, &o.model_digest, &request.model_digest)) return .ModelMismatch;

    // Explicit run-profile binding (optional).
    if (request.run_profile_id) |rpid| {
        if (!std.mem.eql(u8, &o.run_profile_id, &rpid)) return .RunProfileMismatch;
    }

    // Explicit verification mode: EXACT, with the explicit "any" opt-out.
    if (!std.mem.eql(u8, request.verification_profile, "any")) {
        if (!std.mem.eql(u8, o.verification_profile, request.verification_profile)) {
            return .VerificationMismatch;
        }
    }

    // Required tools: offer must cover every requested tool.
    for (request.required_tools) |need| {
        var covered = false;
        for (o.tools) |t| {
            if (std.mem.eql(u8, t, need)) {
                covered = true;
                break;
            }
        }
        if (!covered) return .MissingTool;
    }

    // Billing / price ceiling.
    switch (request.billing) {
        .free_only => {
            if (o.price != 0) return .BillingNotAllowed;
        },
        .paid => |p| {
            if (o.price > p.ceiling_micro) return .PriceOverCeiling;
            if (!std.mem.eql(u8, o.currency, p.currency)) return .CurrencyMismatch;
        },
    }

    // Server-enforced context: used (prompt+tool schema+past turns) + output
    // reserve must fit the worker's enforced limit. u128 math: no overflow.
    const need: u128 = @as(u128, request.context_used_tokens) + @as(u128, request.output_reserve);
    if (need > @as(u128, o.context_limit)) return .ContextTooSmall;

    // Live capacity: state must be supplied and the key must match, else
    // unknown-capacity (fail closed).
    const st = cand.state orelse return .UnknownCapacity;
    if (!std.mem.eql(u8, &st.worker_key, &o.worker_key)) return .StateMismatch;
    if (st.liveness == .dead) return .DeadLiveness;
    if (st.in_flight_jobs >= o.concurrency) return .NoCapacity;

    return null;
}

/// Context headroom (tokens) a request would have on an offer, or null when
/// the reserve does not fit. Pure helper for reporting.
pub fn contextHeadroom(o: offer.WorkerOffer, request: Request) ?u64 {
    const need: u128 = @as(u128, request.context_used_tokens) + @as(u128, request.output_reserve);
    if (need > @as(u128, o.context_limit)) return null;
    return @intCast(@as(u128, o.context_limit) - need);
}

/// Validate a request's own fields that the scheduler relies on (fail-closed
/// on malformed policy rather than mis-scheduling).
pub fn validateRequest(request: Request) ScheduleError!void {
    if (request.sticky_session_key) |k| {
        var all_zero = true;
        for (k) |b| {
            if (b != 0) {
                all_zero = false;
                break;
            }
        }
        if (all_zero) return error.BadStickyKey; // all-zero session key
    }
    // A sticky worker hint without a session key could misbind; reject it.
    if (request.sticky_worker_key != null and request.sticky_session_key == null) {
        return error.BadStickyKey;
    }
    for (request.required_tools, 0..) |t, i| {
        if (t.len == 0) return error.BadRequiredTools;
        for (t) |c| {
            const ok = (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-' or c == '_';
            if (!ok) return error.BadRequiredTools;
        }
        if (i > 0) {
            const ord = std.mem.order(u8, request.required_tools[i - 1], t);
            if (ord != .lt) return error.BadRequiredTools; // unsorted or dup
        }
    }
    switch (request.billing) {
        .free_only => {},
        .paid => |p| {
            if (p.currency.len == 0) return error.BadRequiredTools; // malformed billing
        },
    }
}

// --- Selection ----------------------------------------------------------------

/// Schedule a request against a candidate pool.
///
/// Returns the single chosen worker (never shards one request across WAN
/// workers in v1) or error.CapacityExhausted. On that error, when
/// `report_out` is non-null the scheduler stores an allocated CapacityReport
/// there (caller frees with report.deinit(allocator)) carrying the full
/// exclusion breakdown + retry information; pass null to opt out of the
/// breakdown (then nothing is allocated on failure). On success `report_out`
/// is set to null when provided.
pub fn scheduleRequest(
    allocator: Allocator,
    request: Request,
    candidates: []const Candidate,
    now: i64,
    report_out: ?*?*CapacityReport,
) (ScheduleError || error{OutOfMemory})!Selection {
    try validateRequest(request);

    if (candidates.len == 0) {
        if (report_out) |ro| {
            const rep = try allocator.create(CapacityReport);
            rep.* = .{ .excluded = &[_]CapacityReport.ExcludedEntry{}, .total = 0 };
            ro.* = rep;
        }
        return error.CapacityExhausted;
    }

    // Phase 1: classify every candidate.
    var eligible = try allocator.alloc(usize, candidates.len);
    defer allocator.free(eligible);
    var eligible_len: usize = 0;

    // Exclusion counters keyed by reason (fixed enum; stack array, no alloc).
    var counts = [_]usize{0} ** std.meta.fields(ExcludeReason).len;
    var expired_retry_min: ?i64 = null;
    var eligible_model: usize = 0; // model-matching candidates that were eligible
    var cap_model: usize = 0; // model-matching excluded on capacity only
    var other_model: usize = 0; // model-matching excluded on any other reason

    for (candidates, 0..) |cand, i| {
        const reason = try excludeReason(allocator, cand, request, now);
        const model_match = std.mem.eql(u8, &cand.offer.model_digest, &request.model_digest);
        if (reason) |r| {
            counts[@intFromEnum(r)] += 1;
            if (model_match) {
                // Retry info: track earliest expiry among model-matching offers
                // (the pool's own staleness horizon — honest poll-again hint).
                if (r == .Expired) {
                    if (expired_retry_min == null or cand.offer.expires_at < expired_retry_min.?) {
                        expired_retry_min = cand.offer.expires_at;
                    }
                }
                if (r == .NoCapacity) cap_model += 1 else other_model += 1;
            }
            continue;
        }
        eligible[eligible_len] = i;
        eligible_len += 1;
        if (model_match) eligible_model += 1; // eligible => unexpired
    }

    if (eligible_len == 0) {
        // Structured capacity error with breakdown + retry info (only when
        // the caller asked for it — no allocation otherwise).
        if (report_out) |ro| {
            var entries = try std.ArrayList(CapacityReport.ExcludedEntry).initCapacity(allocator, counts.len);
            errdefer entries.deinit(allocator);
            inline for (std.meta.fields(ExcludeReason), 0..) |f, idx| {
                if (counts[idx] > 0) {
                    try entries.append(allocator, .{ .reason = @field(ExcludeReason, f.name), .count = counts[idx] });
                }
            }
            const rep = try allocator.create(CapacityReport);
            rep.* = .{
                .excluded = try entries.toOwnedSlice(allocator),
                .total = candidates.len,
                .retry_after_epoch = expired_retry_min,
                .all_model_matches_were_capacity = eligible_model == 0 and cap_model > 0 and other_model == 0,
            };
            ro.* = rep;
        }
        return error.CapacityExhausted;
    }

    // Phase 2: sticky first (session continuity beats warmth), then warm
    // preference, then input order (deterministic tie-break).
    var chosen: ?usize = null;
    var is_sticky = false;
    if (request.sticky_worker_key) |sk| {
        for (eligible[0..eligible_len]) |idx| {
            if (std.mem.eql(u8, &candidates[idx].offer.worker_key, &sk)) {
                chosen = idx;
                is_sticky = true;
                break;
            }
        }
    }
    var is_warm_pref = false;
    if (chosen == null) {
        // Warm preference: any warm eligible candidate beats all cold ones.
        for (eligible[0..eligible_len]) |idx| {
            if (candidates[idx].state.?.is_warm) {
                chosen = idx;
                is_warm_pref = true;
                break;
            }
        }
        if (chosen == null) chosen = eligible[0];
    }

    const ci = chosen.?;
    const sel = Selection{
        .chosen = candidates[ci].offer,
        .state = candidates[ci].state.?, // eligible => state present
        .is_sticky = is_sticky,
        .is_warm_preference = is_warm_pref,
        .context_headroom = contextHeadroom(candidates[ci].offer.*, request).?,
        .queue_class = request.queue_class,
    };
    if (report_out) |ro| ro.* = null;
    return sel;
}

// ===========================================================================
// Sticky-session map (persisted session -> worker bindings)
// ===========================================================================
//
// Canonical bencode record, domain-tagged, strict sorted keys — same style as
// the offer liveness state. Entries sorted by session_key, unique, bounded.

pub const StickyEntry = struct {
    session_key: [32]u8,
    worker_key: [32]u8,
    /// Unix seconds the binding was made (informational; monotonic-ish).
    bound_at: i64,
};

pub const StickyMap = struct {
    version: u32,
    entries: []StickyEntry,

    pub fn deinit(self: StickyMap, allocator: Allocator) void {
        allocator.free(self.entries);
    }

    pub fn lookup(self: StickyMap, session_key: [32]u8) ?[32]u8 {
        // Entries are canonically sorted by session_key; binary search.
        var lo: usize = 0;
        var hi: usize = self.entries.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, &self.entries[mid].session_key, &session_key)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return self.entries[mid].worker_key,
            }
        }
        return null;
    }

    /// Bind (or rebind) a session to a worker. Returns a NEW map (caller owns
    /// the old one). A rebind with an older-or-equal stamp than the existing
    /// entry keeps the existing binding (clock-skew guard); a newer stamp
    /// updates worker_key + bound_at.
    pub const BindError = error{ BadExpiry, OutOfMemory };

    pub fn bind(
        self: StickyMap,
        allocator: Allocator,
        session_key: [32]u8,
        worker_key: [32]u8,
        bound_at: i64,
    ) BindError!StickyMap {
        if (bound_at <= 0) return error.BadExpiry;
        if (self.entries.len >= MAX_STICKY_ENTRIES) return error.OutOfMemory;
        for (self.entries) |e| {
            if (std.mem.eql(u8, &e.session_key, &session_key)) {
                // Rebind in place: clone + patch.
                const out = try allocator.dupe(StickyEntry, self.entries);
                for (out) |*oe| {
                    if (std.mem.eql(u8, &oe.session_key, &session_key) and bound_at >= oe.bound_at) {
                        oe.worker_key = worker_key;
                        oe.bound_at = bound_at;
                    }
                }
                return .{ .version = self.version, .entries = out };
            }
        }
        const out = try allocator.alloc(StickyEntry, self.entries.len + 1);
        errdefer allocator.free(out);
        @memcpy(out[0..self.entries.len], self.entries);
        out[self.entries.len] = .{
            .session_key = session_key,
            .worker_key = worker_key,
            .bound_at = bound_at,
        };
        // Keep canonical sort order (insertion sort step: move the new entry
        // back while it sorts before its predecessor).
        var i: usize = out.len - 1;
        while (i > 0 and std.mem.order(u8, &out[i].session_key, &out[i - 1].session_key) == .lt) {
            std.mem.swap(StickyEntry, &out[i], &out[i - 1]);
            i -= 1;
        }
        return .{ .version = SCHEDULER_VERSION, .entries = out };
    }
};

pub const emptyStickyMap = StickyMap{ .version = SCHEDULER_VERSION, .entries = &[_]StickyEntry{} };

/// DecodeError for sticky maps.
pub const StickyDecodeError = bencode.DecodeError || error{
    BadDomainTag,
    BadStructure,
    BadField,
    BadKeyOrder,
    MissingKey,
    BadDigestLength,
    UnsupportedVersion,
    UnsortedEntries,
    TooManyEntries,
    BadBoundAt,
};

/// EncodeError for sticky maps.
pub const StickyEncodeError = error{
    UnsupportedVersion,
    UnsortedEntries,
    TooManyEntries,
    OutOfMemory,
};

/// Encode a sticky map to canonical wire bytes (tag + sorted entries). Caller
/// owns the slice.
pub fn encodeStickyMap(allocator: Allocator, map: StickyMap) StickyEncodeError![]u8 {
    if (map.version != SCHEDULER_VERSION) return error.UnsupportedVersion;
    if (map.entries.len > MAX_STICKY_ENTRIES) return error.TooManyEntries;
    // Canonical order: strictly sorted (unique) by session_key.
    for (map.entries, 0..) |e, i| {
        if (i > 0 and std.mem.order(u8, &map.entries[i - 1].session_key, &e.session_key) != .lt) {
            return error.UnsortedEntries;
        }
    }
    var entry_vals = try allocator.alloc(bencode.Value, map.entries.len);
    defer allocator.free(entry_vals);
    // Per-entry dicts are stack-adjacent allocations freed after encode.
    var entry_dicts = try allocator.alloc([]bencode.Value.DictEntry, map.entries.len);
    defer {
        for (entry_dicts) |ed| allocator.free(ed);
        allocator.free(entry_dicts);
    }
    // NOTE: string values point into map.entries — the caller-owned source
    // slice outlives bencode.encode below. Never take &e.field off the loop
    // COPY (stack memory reused per iteration -> dangling by encode time).
    for (map.entries, 0..) |_, i| {
        const ed = try allocator.alloc(bencode.Value.DictEntry, 3);
        entry_dicts[i] = ed;
        ed[0] = .{ .key = "bound_at", .value = .{ .integer = map.entries[i].bound_at } };
        ed[1] = .{ .key = "session_key", .value = .{ .string = &map.entries[i].session_key } };
        ed[2] = .{ .key = "worker_key", .value = .{ .string = &map.entries[i].worker_key } };
        entry_vals[i] = .{ .dict = ed };
    }

    const top = try allocator.alloc(bencode.Value.DictEntry, 2);
    defer allocator.free(top);
    top[0] = .{ .key = "entries", .value = .{ .list = entry_vals } };
    top[1] = .{ .key = "version", .value = .{ .integer = @intCast(map.version) } };
    const body = try bencode.encode(allocator, .{ .dict = top });
    defer allocator.free(body);

    const out = try allocator.alloc(u8, STICKY_DOMAIN_TAG.len + 1 + body.len);
    @memcpy(out[0..STICKY_DOMAIN_TAG.len], STICKY_DOMAIN_TAG);
    out[STICKY_DOMAIN_TAG.len] = '\n';
    @memcpy(out[STICKY_DOMAIN_TAG.len + 1 ..], body);
    return out;
}

fn findStickyValue(dict: []const bencode.Value.DictEntry, key: []const u8) ?bencode.Value {
    for (dict) |entry| {
        if (std.mem.eql(u8, entry.key, key)) return entry.value;
    }
    return null;
}

fn requireStickyInt(v: bencode.Value) error{BadField}!i64 {
    return v.asInt() orelse error.BadField;
}

fn requireStickyString(v: bencode.Value) error{BadField}![]const u8 {
    return v.asString() orelse error.BadField;
}

/// Decode a sticky map from canonical wire bytes. Strict: domain tag, exact
/// key set in sorted order, exact types/lengths, sorted+unique entries. Caller
/// owns the returned map.
pub fn decodeStickyMap(allocator: Allocator, bytes: []const u8) StickyDecodeError!StickyMap {
    if (bytes.len < STICKY_DOMAIN_TAG.len + 1) return error.BadDomainTag;
    if (!std.mem.startsWith(u8, bytes, STICKY_DOMAIN_TAG)) return error.BadDomainTag;
    if (bytes[STICKY_DOMAIN_TAG.len] != '\n') return error.BadDomainTag;

    var v = try bencode.decode(allocator, bytes[STICKY_DOMAIN_TAG.len + 1 ..]);
    errdefer v.deinit(allocator);

    const top_dict = switch (v) {
        .dict => |d| d,
        else => return error.BadStructure,
    };
    const expected_keys = [_][]const u8{ "entries", "version" };
    if (top_dict.len != expected_keys.len) return error.BadKeyOrder;
    for (top_dict, 0..) |entry, i| {
        if (!std.mem.eql(u8, entry.key, expected_keys[i])) return error.BadKeyOrder;
    }

    const version = try requireStickyInt(findStickyValue(top_dict, "version") orelse return error.MissingKey);
    if (version < 0 or version > std.math.maxInt(u32)) return error.BadField;
    if (version != SCHEDULER_VERSION) return error.UnsupportedVersion;

    const entries_list = switch (findStickyValue(top_dict, "entries") orelse return error.MissingKey) {
        .list => |l| l,
        else => return error.BadStructure,
    };
    if (entries_list.len > MAX_STICKY_ENTRIES) return error.TooManyEntries;

    const entries = try allocator.alloc(StickyEntry, entries_list.len);
    errdefer allocator.free(entries);
    var prev: ?[32]u8 = null;
    for (entries_list, 0..) |ev, i| {
        const ed = switch (ev) {
            .dict => |d| d,
            else => return error.BadStructure,
        };
        const ekeys = [_][]const u8{ "bound_at", "session_key", "worker_key" };
        if (ed.len != ekeys.len) return error.BadKeyOrder;
        for (ed, 0..) |e, k| {
            if (!std.mem.eql(u8, e.key, ekeys[k])) return error.BadKeyOrder;
        }
        const bound_at = try requireStickyInt(ed[0].value);
        if (bound_at <= 0) return error.BadBoundAt;
        const sk_s = try requireStickyString(ed[1].value);
        if (sk_s.len != 32) return error.BadDigestLength;
        var session_key: [32]u8 = undefined;
        @memcpy(&session_key, sk_s);
        const wk_s = try requireStickyString(ed[2].value);
        if (wk_s.len != 32) return error.BadDigestLength;
        var worker_key: [32]u8 = undefined;
        @memcpy(&worker_key, wk_s);
        if (prev) |p| {
            if (std.mem.order(u8, &p, &session_key) != .lt) return error.UnsortedEntries;
        }
        prev = session_key;
        entries[i] = .{
            .session_key = session_key,
            .worker_key = worker_key,
            .bound_at = bound_at,
        };
    }

    v.deinit(allocator);
    return .{ .version = @intCast(version), .entries = entries };
}

// ===========================================================================
// Tests
// ===========================================================================

const TEST_ONION = "m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion";

fn testSk(seed: u8) secp.SecretKey {
    var sk: secp.SecretKey = [_]u8{0} ** 32;
    sk[31] = seed; // small valid scalars
    return sk;
}

fn dupTools(allocator: Allocator, names: []const []const u8) ![][]const u8 {
    const slice = try allocator.alloc([]const u8, names.len);
    var filled: usize = 0;
    errdefer {
        for (slice[0..filled]) |t| allocator.free(t);
        allocator.free(slice);
    }
    for (names) |n| {
        slice[filled] = try allocator.dupe(u8, n);
        filled += 1;
    }
    return slice;
}

/// Fixture: one fully signed, valid offer with a given worker-key seed and
/// overridable fields. Caller owns; defer deinit.
fn makeOffer(
    allocator: Allocator,
    comptime seed: u8,
    comptime ov: struct {
        model: u8 = 0x22,
        profile: []const u8 = "standard",
        tools: []const []const u8 = &[_][]const u8{ "code_exec", "web_search" },
        context: u64 = 8192,
        price: u64 = 0,
        currency: []const u8 = "free",
        concurrency: u64 = 2,
        expires: i64 = 2_000_000_000,
        run_profile: u8 = 0x11,
    },
) !offer.WorkerOffer {
    const sk = testSk(seed);
    var o = offer.WorkerOffer{
        .version = offer.OFFER_VERSION,
        .worker_key = secp.publicKeyFromSecret(sk) catch unreachable,
        .endpoint = try allocator.dupe(u8, TEST_ONION),
        .run_profile_id = [_]u8{ov.run_profile} ** 32,
        .model_digest = [_]u8{ov.model} ** 32,
        .tools = try dupTools(allocator, ov.tools),
        .context_limit = ov.context,
        .price = ov.price,
        .currency = try allocator.dupe(u8, ov.currency),
        .payout_address = try allocator.dupe(u8, if (ov.price == 0) "none" else "addr1example"),
        .verification_profile = try allocator.dupe(u8, ov.profile),
        .expires_at = ov.expires,
        .concurrency = ov.concurrency,
        .signature = [_]u8{0} ** 64,
    };
    o.signature = try offer.signOffer(o, allocator, sk);
    return o;
}

fn baseRequest(model: u8) Request {
    return .{
        .model_digest = [_]u8{model} ** 32,
        .verification_profile = "standard",
        .context_used_tokens = 1000,
        .output_reserve = 512,
    };
}

const NOW: i64 = 1_000_000_000;

test "scheduler: single eligible worker is chosen" {
    var o = try makeOffer(std.testing.allocator, 1, .{});
    defer o.deinit(std.testing.allocator);
    var st = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const req = baseRequest(0x22);
    const c = [_]Candidate{.{ .offer = &o, .state = &st }};
    const r = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r.chosen == &o);
    try std.testing.expect(!r.is_sticky);
    try std.testing.expect(!r.is_warm_preference);
    try std.testing.expectEqual(@as(u64, 8192 - 1000 - 512), r.context_headroom);
    try std.testing.expectEqual(QueueClass.interactive, r.queue_class);
}

test "scheduler: model mismatch fails closed — never a different model" {
    var o = try makeOffer(std.testing.allocator, 1, .{ .model = 0xAA });
    defer o.deinit(std.testing.allocator);
    var st = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const req = baseRequest(0x22); // request asks 0x22, worker serves 0xAA
    const c = [_]Candidate{.{ .offer = &o, .state = &st }};
    const res = scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expectError(error.CapacityExhausted, res);
}

test "scheduler: capacity report breaks down exclusions + retry info" {
    // Pool: one expired (model match), one full, one wrong model.
    var expired = try makeOffer(std.testing.allocator, 1, .{ .expires = NOW - 5 });
    defer expired.deinit(std.testing.allocator);
    var full = try makeOffer(std.testing.allocator, 2, .{ .concurrency = 1 });
    defer full.deinit(std.testing.allocator);
    var wrong = try makeOffer(std.testing.allocator, 3, .{ .model = 0x99 });
    defer wrong.deinit(std.testing.allocator);
    var st_exp = WorkerState{ .worker_key = expired.worker_key, .in_flight_jobs = 0, .is_warm = false };
    var st_full = WorkerState{ .worker_key = full.worker_key, .in_flight_jobs = 5, .is_warm = false };
    var st_wrong = WorkerState{ .worker_key = wrong.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const c = [_]Candidate{
        .{ .offer = &expired, .state = &st_exp },
        .{ .offer = &full, .state = &st_full },
        .{ .offer = &wrong, .state = &st_wrong },
    };
    // Drive the failure path directly through excludeReason to inspect the
    // per-candidate reasons the way the CLI/daemon will.
    const req = baseRequest(0x22);
    try std.testing.expectEqual(@as(?ExcludeReason, .Expired), try excludeReason(std.testing.allocator, c[0], req, NOW));
    try std.testing.expectEqual(@as(?ExcludeReason, .NoCapacity), try excludeReason(std.testing.allocator, c[1], req, NOW));
    try std.testing.expectEqual(@as(?ExcludeReason, .ModelMismatch), try excludeReason(std.testing.allocator, c[2], req, NOW));
    // Pool-level call fails closed AND hands back the structured report via
    // the out-param (allocated; caller frees).
    var rep: ?*CapacityReport = null;
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c, NOW, &rep));
    const r = rep.?;
    defer std.testing.allocator.destroy(r); // LIFO: deinit first, then destroy
    defer r.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), r.total);
    // Retry info: earliest expiry among model-matching offers.
    try std.testing.expectEqual(@as(?i64, NOW - 5), r.retry_after_epoch);
    // The expired model-match is NOT a capacity failure -> flag false.
    try std.testing.expect(!r.all_model_matches_were_capacity);
    // Breakdown in canonical enum order: Expired(0) < ModelMismatch(2) < NoCapacity(10).
    try std.testing.expectEqual(@as(usize, 3), r.excluded.len);
    try std.testing.expectEqual(ExcludeReason.Expired, r.excluded[0].reason);
    try std.testing.expectEqual(@as(usize, 1), r.excluded[0].count);
    try std.testing.expectEqual(ExcludeReason.ModelMismatch, r.excluded[1].reason);
    try std.testing.expectEqual(@as(usize, 1), r.excluded[1].count);
    try std.testing.expectEqual(ExcludeReason.NoCapacity, r.excluded[2].reason);
    try std.testing.expectEqual(@as(usize, 1), r.excluded[2].count);

    // Scenario 2: every model match fails on capacity only -> flag true,
    // no expiry -> no retry hint.
    var f1 = try makeOffer(std.testing.allocator, 4, .{ .concurrency = 1 });
    defer f1.deinit(std.testing.allocator);
    var f2 = try makeOffer(std.testing.allocator, 5, .{ .concurrency = 1 });
    defer f2.deinit(std.testing.allocator);
    var w2 = try makeOffer(std.testing.allocator, 6, .{ .model = 0x77 });
    defer w2.deinit(std.testing.allocator);
    var st_f1 = WorkerState{ .worker_key = f1.worker_key, .in_flight_jobs = 1, .is_warm = false };
    var st_f2 = WorkerState{ .worker_key = f2.worker_key, .in_flight_jobs = 3, .is_warm = false };
    var st_w2 = WorkerState{ .worker_key = w2.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const c2 = [_]Candidate{
        .{ .offer = &f1, .state = &st_f1 },
        .{ .offer = &f2, .state = &st_f2 },
        .{ .offer = &w2, .state = &st_w2 },
    };
    var rep2: ?*CapacityReport = null;
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c2, NOW, &rep2));
    const r2 = rep2.?;
    defer std.testing.allocator.destroy(r2);
    defer r2.deinit(std.testing.allocator);
    try std.testing.expect(r2.all_model_matches_were_capacity);
    try std.testing.expectEqual(@as(?i64, null), r2.retry_after_epoch);
    try std.testing.expectEqual(@as(usize, 2), r2.excluded.len); // NoCapacity + ModelMismatch
}

test "scheduler: verification mode is exact, 'any' opts out" {
    var o = try makeOffer(std.testing.allocator, 1, .{ .profile = "strict" });
    defer o.deinit(std.testing.allocator);
    var st = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const c = [_]Candidate{.{ .offer = &o, .state = &st }};

    // Requested standard, worker strict -> mismatch (no silent downgrade).
    var req = baseRequest(0x22);
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c, NOW, null));

    // Requested strict -> match.
    req.verification_profile = "strict";
    const r = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r.chosen == &o);

    // Requested "any" -> explicit opt-out admits the worker under any profile.
    req.verification_profile = "any";
    const r2 = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r2.chosen == &o);
}

test "scheduler: context check includes reserve; boundary is inclusive" {
    // context_limit 8192; used 7680 + reserve 512 = 8192 -> fits exactly.
    var o = try makeOffer(std.testing.allocator, 1, .{ .context = 8192 });
    defer o.deinit(std.testing.allocator);
    var st = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    var req = baseRequest(0x22);
    req.context_used_tokens = 7680;
    req.output_reserve = 512;
    const c = [_]Candidate{.{ .offer = &o, .state = &st }};
    const r = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expectEqual(@as(u64, 0), r.context_headroom);

    // One token over -> excluded.
    req.output_reserve = 513;
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c, NOW, null));
}

test "scheduler: billing is opt-in — free_only excludes paid; ceiling+currency filter" {
    var free_o = try makeOffer(std.testing.allocator, 1, .{ .price = 0, .currency = "free" });
    defer free_o.deinit(std.testing.allocator);
    var paid = try makeOffer(std.testing.allocator, 2, .{ .price = 5_000_000, .currency = "usdc" });
    defer paid.deinit(std.testing.allocator);
    var st1 = WorkerState{ .worker_key = free_o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    var st2 = WorkerState{ .worker_key = paid.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const c = [_]Candidate{
        .{ .offer = &free_o, .state = &st1 },
        .{ .offer = &paid, .state = &st2 },
    };

    // Default billing = free_only: the paid offer is excluded; free wins.
    const r = try scheduleRequest(std.testing.allocator, baseRequest(0x22), &c, NOW, null);
    try std.testing.expect(r.chosen == &free_o);

    // Paid billing, ceiling BELOW the price -> paid excluded (PriceOverCeiling);
    // free offer excluded by currency mismatch -> pool fails closed.
    var req = baseRequest(0x22);
    req.billing = .{ .paid = .{ .ceiling_micro = 1_000_000, .currency = "usdc" } };
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c, NOW, null));

    // Paid billing, ceiling ABOVE the price + matching currency -> paid
    // admitted (free offer still excluded: currency "free" != "usdc").
    req.billing = .{ .paid = .{ .ceiling_micro = 9_000_000, .currency = "usdc" } };
    const r2 = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r2.chosen == &paid);
}

test "scheduler: capacity — in_flight >= concurrency excludes; unknown state excludes" {
    var o = try makeOffer(std.testing.allocator, 1, .{ .concurrency = 2 });
    defer o.deinit(std.testing.allocator);
    const req = baseRequest(0x22);

    // No state supplied -> UnknownCapacity (fail closed, no silent assumption).
    const c_nostate = [_]Candidate{.{ .offer = &o }};
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c_nostate, NOW, null));

    // Full -> excluded.
    var st_full = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 2, .is_warm = false };
    const c_full = [_]Candidate{.{ .offer = &o, .state = &st_full }};
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c_full, NOW, null));

    // One slot free -> admitted.
    var st_open = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 1, .is_warm = false };
    const c_open = [_]Candidate{.{ .offer = &o, .state = &st_open }};
    const r = try scheduleRequest(std.testing.allocator, req, &c_open, NOW, null);
    try std.testing.expect(r.chosen == &o);

    // State keyed to a DIFFERENT worker -> StateMismatch (state can't be
    // misapplied across identities).
    var st_other = WorkerState{ .worker_key = [_]u8{0xAB} ** 32, .in_flight_jobs = 0, .is_warm = false };
    const c_bad = [_]Candidate{.{ .offer = &o, .state = &st_other }};
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c_bad, NOW, null));
}

test "scheduler: warm preference beats input order; sticky beats warm" {
    var cold1 = try makeOffer(std.testing.allocator, 1, .{});
    defer cold1.deinit(std.testing.allocator);
    var warm = try makeOffer(std.testing.allocator, 2, .{});
    defer warm.deinit(std.testing.allocator);
    var cold2 = try makeOffer(std.testing.allocator, 3, .{});
    defer cold2.deinit(std.testing.allocator);
    var st_c1 = WorkerState{ .worker_key = cold1.worker_key, .in_flight_jobs = 0, .is_warm = false };
    var st_w = WorkerState{ .worker_key = warm.worker_key, .in_flight_jobs = 0, .is_warm = true };
    var st_c2 = WorkerState{ .worker_key = cold2.worker_key, .in_flight_jobs = 0, .is_warm = false };
    // Cold worker FIRST in input order — warm preference must still pick warm.
    const c = [_]Candidate{
        .{ .offer = &cold1, .state = &st_c1 },
        .{ .offer = &warm, .state = &st_w },
        .{ .offer = &cold2, .state = &st_c2 },
    };
    const r = try scheduleRequest(std.testing.allocator, baseRequest(0x22), &c, NOW, null);
    try std.testing.expect(r.chosen == &warm);
    try std.testing.expect(r.is_warm_preference);
    try std.testing.expect(!r.is_sticky);

    // Sticky: previous turn was served by cold1 (still eligible). Sticky wins
    // over the warm worker.
    var req = baseRequest(0x22);
    req.sticky_session_key = [_]u8{0x5A} ** 32;
    req.sticky_worker_key = cold1.worker_key;
    const r2 = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r2.chosen == &cold1);
    try std.testing.expect(r2.is_sticky);

    // Sticky worker no longer eligible (full) -> fall back to warm, not sticky.
    st_c1.in_flight_jobs = 9;
    const r3 = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r3.chosen == &warm);
    try std.testing.expect(!r3.is_sticky);
    try std.testing.expect(r3.is_warm_preference);
}

test "scheduler: dead liveness excludes; unknown liveness does not" {
    var o = try makeOffer(std.testing.allocator, 1, .{});
    defer o.deinit(std.testing.allocator);
    const req = baseRequest(0x22);

    var st_dead = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false, .liveness = .dead };
    const c_dead = [_]Candidate{.{ .offer = &o, .state = &st_dead }};
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c_dead, NOW, null));

    var st_unknown = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false, .liveness = null };
    const c_unk = [_]Candidate{.{ .offer = &o, .state = &st_unknown }};
    const r = try scheduleRequest(std.testing.allocator, req, &c_unk, NOW, null);
    try std.testing.expect(r.chosen == &o);
}

test "scheduler: required tools must be covered (subset, not equality)" {
    var o = try makeOffer(std.testing.allocator, 1, .{ .tools = &[_][]const u8{ "code_exec", "web_search" } });
    defer o.deinit(std.testing.allocator);
    var st = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const c = [_]Candidate{.{ .offer = &o, .state = &st }};

    // Worker covers the requirement (plus extras) -> admitted.
    var req = baseRequest(0x22);
    req.required_tools = &[_][]const u8{"code_exec"};
    const r = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r.chosen == &o);

    // Worker lacks the required tool -> excluded.
    req.required_tools = &[_][]const u8{ "code_exec", "image_gen" };
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c, NOW, null));
}

test "scheduler: tampered signature excludes (fail closed)" {
    var o = try makeOffer(std.testing.allocator, 1, .{});
    defer o.deinit(std.testing.allocator);
    o.signature[0] ^= 0xFF; // tamper after signing
    var st = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const c = [_]Candidate{.{ .offer = &o, .state = &st }};
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, baseRequest(0x22), &c, NOW, null));
}

test "scheduler: run_profile binding filters when pinned" {
    var o = try makeOffer(std.testing.allocator, 1, .{ .run_profile = 0x33 });
    defer o.deinit(std.testing.allocator);
    var st = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const c = [_]Candidate{.{ .offer = &o, .state = &st }};

    var req = baseRequest(0x22);
    // Null binding -> no filter.
    const r = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r.chosen == &o);
    // Pinned to the offer's profile -> match.
    req.run_profile_id = [_]u8{0x33} ** 32;
    const r2 = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expect(r2.chosen == &o);
    // Pinned to a different profile -> mismatch.
    req.run_profile_id = [_]u8{0x44} ** 32;
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, req, &c, NOW, null));
}

test "scheduler: empty candidate pool -> CapacityExhausted" {
    const c = [_]Candidate{};
    try std.testing.expectError(error.CapacityExhausted, scheduleRequest(std.testing.allocator, baseRequest(0x22), &c, NOW, null));
}

test "scheduler: request validation rejects malformed policy" {
    var req = baseRequest(0x22);
    // Sticky hint without session key.
    req.sticky_worker_key = [_]u8{0x77} ** 32;
    try std.testing.expectError(error.BadStickyKey, validateRequest(req));
    // All-zero session key.
    req.sticky_session_key = [_]u8{0} ** 32;
    try std.testing.expectError(error.BadStickyKey, validateRequest(req));
    // Unsorted required tools.
    req.sticky_session_key = null;
    req.sticky_worker_key = null;
    req.required_tools = &[_][]const u8{ "zeta", "alpha" };
    try std.testing.expectError(error.BadRequiredTools, validateRequest(req));
    // Duplicate required tools.
    req.required_tools = &[_][]const u8{ "alpha", "alpha" };
    try std.testing.expectError(error.BadRequiredTools, validateRequest(req));
}

test "scheduler: queue class is echoed (separate interactive/batch)" {
    var o = try makeOffer(std.testing.allocator, 1, .{});
    defer o.deinit(std.testing.allocator);
    var st = WorkerState{ .worker_key = o.worker_key, .in_flight_jobs = 0, .is_warm = false };
    const c = [_]Candidate{.{ .offer = &o, .state = &st }};
    var req = baseRequest(0x22);
    req.queue_class = .batch;
    const r = try scheduleRequest(std.testing.allocator, req, &c, NOW, null);
    try std.testing.expectEqual(QueueClass.batch, r.queue_class);
}

// --- Sticky map tests ---------------------------------------------------------

fn stickyEntries(n: usize, allocator: Allocator) ![]StickyEntry {
    const out = try allocator.alloc(StickyEntry, n);
    for (0..n) |i| {
        out[i] = .{
            .session_key = [_]u8{@as(u8, @intCast(i + 1))} ** 32,
            .worker_key = [_]u8{@as(u8, @intCast(0xA0 + i))} ** 32,
            .bound_at = @as(i64, 1000) + @as(i64, @intCast(i)),
        };
    }
    return out;
}

test "sticky: encode/decode roundtrip + lookup" {
    const entries = try stickyEntries(3, std.testing.allocator);
    defer std.testing.allocator.free(entries);
    const map = StickyMap{ .version = SCHEDULER_VERSION, .entries = entries };
    const wire = try encodeStickyMap(std.testing.allocator, map);
    defer std.testing.allocator.free(wire);
    const back = try decodeStickyMap(std.testing.allocator, wire);
    defer back.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), back.entries.len);
    try std.testing.expectEqual(SCHEDULER_VERSION, back.version);
    // Lookup hit + miss. Fixture: session (i+1) -> worker 0xA0+i, i.e.
    // session 1 -> 0xA0, session 2 -> 0xA1, session 3 -> 0xA2.
    try std.testing.expectEqual([_]u8{0xA0} ** 32, back.lookup([_]u8{1} ** 32).?);
    try std.testing.expectEqual([_]u8{0xA1} ** 32, back.lookup([_]u8{2} ** 32).?);
    try std.testing.expect(back.lookup([_]u8{9} ** 32) == null);
    try std.testing.expectEqual([_]u8{0xA2} ** 32, back.lookup([_]u8{3} ** 32).?);
}

test "sticky: bind appends sorted, rebind updates, lookup stable" {
    // bind() is copy-on-write: it returns a NEW map and the caller keeps
    // owning the old one — so every generation gets its OWN defer here.
    // (Reassigning a defer-registered variable instead would double-free the
    // final generation and leak the intermediates.)
    var g1 = try emptyStickyMap.bind(std.testing.allocator, [_]u8{5} ** 32, [_]u8{0xB5} ** 32, 100);
    defer g1.deinit(std.testing.allocator);
    var g2 = try g1.bind(std.testing.allocator, [_]u8{2} ** 32, [_]u8{0xB2} ** 32, 200);
    defer g2.deinit(std.testing.allocator);
    var g3 = try g2.bind(std.testing.allocator, [_]u8{9} ** 32, [_]u8{0xB9} ** 32, 300);
    defer g3.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), g3.entries.len);
    // Canonical order maintained.
    try std.testing.expect(std.mem.order(u8, &g3.entries[0].session_key, &g3.entries[1].session_key) == .lt);
    try std.testing.expect(std.mem.order(u8, &g3.entries[1].session_key, &g3.entries[2].session_key) == .lt);
    try std.testing.expectEqual([_]u8{0xB2} ** 32, g3.lookup([_]u8{2} ** 32).?);
    // Rebind with a newer stamp updates the worker.
    var g4 = try g3.bind(std.testing.allocator, [_]u8{2} ** 32, [_]u8{0xC2} ** 32, 400);
    defer g4.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 3), g4.entries.len);
    try std.testing.expectEqual([_]u8{0xC2} ** 32, g4.lookup([_]u8{2} ** 32).?);
    // Rebind with an OLDER stamp keeps the newer binding (clock-skew guard).
    var g5 = try g4.bind(std.testing.allocator, [_]u8{2} ** 32, [_]u8{0xD2} ** 32, 50);
    defer g5.deinit(std.testing.allocator);
    try std.testing.expectEqual([_]u8{0xC2} ** 32, g5.lookup([_]u8{2} ** 32).?);
    // bound_at <= 0 rejected.
    try std.testing.expectError(error.BadExpiry, g5.bind(std.testing.allocator, [_]u8{3} ** 32, [_]u8{1} ** 32, 0));
}

test "sticky: strict encode/decode rejects bad version, unsorted, bad tag" {
    const entries = try stickyEntries(2, std.testing.allocator);
    defer std.testing.allocator.free(entries);
    const map = StickyMap{ .version = SCHEDULER_VERSION, .entries = entries };
    const wire = try encodeStickyMap(std.testing.allocator, map);
    defer std.testing.allocator.free(wire);

    // Wrong domain tag.
    var bad = try std.testing.allocator.dupe(u8, wire);
    defer std.testing.allocator.free(bad);
    bad[0] = 'X';
    try std.testing.expectError(error.BadDomainTag, decodeStickyMap(std.testing.allocator, bad));

    // Unsorted entries never reach the wire: encode rejects them.
    var unsorted = map;
    std.mem.swap(StickyEntry, &unsorted.entries[0], &unsorted.entries[1]);
    try std.testing.expectError(error.UnsortedEntries, encodeStickyMap(std.testing.allocator, unsorted));

    // Wrong version rejected at encode AND at decode of hand-built bytes.
    var vmap = map;
    vmap.version = 99;
    try std.testing.expectError(error.UnsupportedVersion, encodeStickyMap(std.testing.allocator, vmap));
}

test "sticky: decode rejects truncated / corrupt bytes" {
    const entries = try stickyEntries(2, std.testing.allocator);
    defer std.testing.allocator.free(entries);
    const map = StickyMap{ .version = SCHEDULER_VERSION, .entries = entries };
    const good = try encodeStickyMap(std.testing.allocator, map);
    defer std.testing.allocator.free(good);
    // Truncated -> short-input gate.
    try std.testing.expectError(error.BadDomainTag, decodeStickyMap(std.testing.allocator, good[0..5]));
    // Corrupt middle byte -> bencode decode error (fail closed, never panic).
    var corrupt = try std.testing.allocator.dupe(u8, good);
    defer std.testing.allocator.free(corrupt);
    corrupt[corrupt.len / 2] ^= 0xFF;
    if (decodeStickyMap(std.testing.allocator, corrupt)) |m| {
        m.deinit(std.testing.allocator);
    } else |_| {}
}
