//! Minimal strict JSON reader + canonical encoder (RFC 8259 subset).
//!
//! Written for the HF catalog importer (the only component allowed HF
//! egress): the Hub API answers JSON, and the catalog store re-encodes
//! selected subtrees (e.g. `cardData`) canonically so change detection does
//! not depend on upstream key order or whitespace.
//!
//! Strictness rules (house style — adversarial input must not slip through):
//!   * exact JSON grammar; trailing bytes after the top-level value rejected
//!   * no trailing commas, no duplicate object keys, no comments
//!   * number grammar validated (no leading `+`, no `.5`, no `1.`)
//!   * string escapes validated, `\uXXXX` surrogate pairs handled, lone
//!     surrogates rejected, whole input UTF-8 validated up front
//!   * nesting depth capped (`max_depth`)
//!
//! `canonical` re-encodes a parsed value deterministically: object keys
//! sorted bytewise, no insignificant whitespace, minimal string escaping.
//! It is NOT a JSON-semantics-preserving round-trip of upstream bytes — it
//! is our own normalization, and consumers must label it as such.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const max_depth = 64;

pub const Error = error{
    InvalidJson,
    UnexpectedEnd,
    InvalidEscape,
    InvalidUnicode,
    InvalidNumber,
    DuplicateKey,
    DepthExceeded,
    OutOfMemory,
};

/// A parsed JSON value. `number` keeps the raw source text (validated but
/// not converted — the importer only ever needs integer sizes and strings,
/// and raw text is lossless). `string` holds decoded, unescaped bytes and
/// owns its memory.
pub const Value = union(enum) {
    null,
    bool: bool,
    number: []const u8,
    string: []const u8,
    array: []const Value,
    object: []const Entry,

    pub const Entry = struct {
        key: []const u8,
        value: Value,
    };

    pub fn get(self: Value, key: []const u8) ?Value {
        return switch (self) {
            .object => |entries| blk: {
                for (entries) |e| {
                    if (std.mem.eql(u8, e.key, key)) break :blk e.value;
                }
                break :blk null;
            },
            else => null,
        };
    }

    pub fn asBool(self: Value) ?bool {
        return switch (self) {
            .bool => |b| b,
            else => null,
        };
    }

    pub fn asString(self: Value) ?[]const u8 {
        return switch (self) {
            .string => |s| s,
            else => null,
        };
    }

    pub fn asNumberText(self: Value) ?[]const u8 {
        return switch (self) {
            .number => |s| s,
            else => null,
        };
    }

    pub fn asArray(self: Value) ?[]const Value {
        return switch (self) {
            .array => |a| a,
            else => null,
        };
    }

    pub fn asObject(self: Value) ?[]const Entry {
        return switch (self) {
            .object => |o| o,
            else => null,
        };
    }

    /// True for JSON `true` or a non-empty, non-"false" string (the Hub API
    /// uses `"gated": "auto"` style values in the wild).
    pub fn asTruthy(self: Value) bool {
        return switch (self) {
            .bool => |b| b,
            .string => |s| s.len > 0 and !std.mem.eql(u8, s, "false"),
            else => false,
        };
    }

    pub fn deinit(self: Value, allocator: Allocator) void {
        switch (self) {
            .null, .bool => {},
            .string => |s| allocator.free(s),
            .number => {}, // borrows from the input buffer
            .array => |items| {
                for (items) |item| item.deinit(allocator);
                allocator.free(items);
            },
            .object => |entries| {
                for (entries) |e| {
                    allocator.free(e.key);
                    e.value.deinit(allocator);
                }
                allocator.free(entries);
            },
        }
    }
};

const Parser = struct {
    allocator: Allocator,
    input: []const u8,
    pos: usize = 0,

    fn peek(self: *Parser) ?u8 {
        if (self.pos >= self.input.len) return null;
        return self.input[self.pos];
    }

    fn skipWs(self: *Parser) void {
        while (self.pos < self.input.len) {
            switch (self.input[self.pos]) {
                ' ', '\t', '\r', '\n' => self.pos += 1,
                else => break,
            }
        }
    }

    fn expect(self: *Parser, lit: []const u8) Error!void {
        if (self.input.len - self.pos < lit.len) return error.UnexpectedEnd;
        if (!std.mem.eql(u8, self.input[self.pos..][0..lit.len], lit)) return error.InvalidJson;
        self.pos += lit.len;
    }

    fn parseValue(self: *Parser, depth: usize) Error!Value {
        if (depth > max_depth) return error.DepthExceeded;
        const c = self.peek() orelse return error.UnexpectedEnd;
        return switch (c) {
            'n' => blk: {
                try self.expect("null");
                break :blk Value{ .null = {} };
            },
            't' => blk: {
                try self.expect("true");
                break :blk Value{ .bool = true };
            },
            'f' => blk: {
                try self.expect("false");
                break :blk Value{ .bool = false };
            },
            '"' => Value{ .string = try self.parseString() },
            '[' => try self.parseArray(depth + 1),
            '{' => try self.parseObject(depth + 1),
            else => try self.parseNumber(),
        };
    }

    fn parseString(self: *Parser) Error![]const u8 {
        // Caller has seen the opening quote.
        self.pos += 1;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        while (true) {
            if (self.pos >= self.input.len) return error.UnexpectedEnd;
            const c = self.input[self.pos];
            switch (c) {
                '"' => {
                    self.pos += 1;
                    return out.toOwnedSlice(self.allocator);
                },
                '\\' => {
                    self.pos += 1;
                    if (self.pos >= self.input.len) return error.UnexpectedEnd;
                    const e = self.input[self.pos];
                    self.pos += 1;
                    switch (e) {
                        '"' => try out.append(self.allocator, '"'),
                        '\\' => try out.append(self.allocator, '\\'),
                        '/' => try out.append(self.allocator, '/'),
                        'b' => try out.append(self.allocator, 0x08),
                        'f' => try out.append(self.allocator, 0x0c),
                        'n' => try out.append(self.allocator, '\n'),
                        'r' => try out.append(self.allocator, '\r'),
                        't' => try out.append(self.allocator, '\t'),
                        'u' => {
                            const cp = try self.parseHex4();
                            var code: u21 = cp;
                            if (cp >= 0xD800 and cp <= 0xDBFF) {
                                // High surrogate: require a following low surrogate.
                                if (self.pos + 1 >= self.input.len) return error.UnexpectedEnd;
                                if (self.input[self.pos] != '\\' or self.input[self.pos + 1] != 'u') return error.InvalidUnicode;
                                self.pos += 2;
                                const lo = try self.parseHex4();
                                if (lo < 0xDC00 or lo > 0xDFFF) return error.InvalidUnicode;
                                code = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            } else if (cp >= 0xDC00 and cp <= 0xDFFF) {
                                return error.InvalidUnicode; // lone low surrogate
                            }
                            var buf: [4]u8 = undefined;
                            const n = std.unicode.utf8Encode(code, &buf) catch return error.InvalidUnicode;
                            try out.appendSlice(self.allocator, buf[0..n]);
                        },
                        else => return error.InvalidEscape,
                    }
                },
                else => {
                    // Raw byte: copy through (whole input was UTF-8 validated).
                    try out.append(self.allocator, c);
                    self.pos += 1;
                },
            }
        }
    }

    fn parseHex4(self: *Parser) Error!u21 {
        if (self.input.len - self.pos < 4) return error.UnexpectedEnd;
        var cp: u21 = 0;
        for (self.input[self.pos..][0..4]) |h| {
            const d: u21 = switch (h) {
                '0'...'9' => h - '0',
                'a'...'f' => h - 'a' + 10,
                'A'...'F' => h - 'A' + 10,
                else => return error.InvalidEscape,
            };
            cp = cp * 16 + d;
        }
        self.pos += 4;
        return cp;
    }

    fn parseNumber(self: *Parser) Error!Value {
        const start = self.pos;
        if (self.peek() == '-') self.pos += 1;
        // Integer part: `0` or `[1-9][0-9]*`.
        if (self.pos >= self.input.len) return error.UnexpectedEnd;
        const c0 = self.input[self.pos];
        if (c0 == '0') {
            self.pos += 1;
        } else if (c0 >= '1' and c0 <= '9') {
            while (self.pos < self.input.len and std.ascii.isDigit(self.input[self.pos])) self.pos += 1;
        } else return error.InvalidNumber;
        // Fraction.
        if (self.pos < self.input.len and self.input[self.pos] == '.') {
            self.pos += 1;
            const fs = self.pos;
            while (self.pos < self.input.len and std.ascii.isDigit(self.input[self.pos])) self.pos += 1;
            if (self.pos == fs) return error.InvalidNumber;
        }
        // Exponent.
        if (self.pos < self.input.len and (self.input[self.pos] == 'e' or self.input[self.pos] == 'E')) {
            self.pos += 1;
            if (self.pos < self.input.len and (self.input[self.pos] == '+' or self.input[self.pos] == '-')) self.pos += 1;
            const es = self.pos;
            while (self.pos < self.input.len and std.ascii.isDigit(self.input[self.pos])) self.pos += 1;
            if (self.pos == es) return error.InvalidNumber;
        }
        return Value{ .number = self.input[start..self.pos] };
    }

    fn parseArray(self: *Parser, depth: usize) Error!Value {
        self.pos += 1; // '['
        var items: std.ArrayList(Value) = .empty;
        errdefer {
            for (items.items) |it| it.deinit(self.allocator);
            items.deinit(self.allocator);
        }
        self.skipWs();
        if (self.peek() == ']') {
            self.pos += 1;
            return Value{ .array = try items.toOwnedSlice(self.allocator) };
        }
        while (true) {
            self.skipWs();
            try items.append(self.allocator, try self.parseValue(depth));
            self.skipWs();
            const c = self.peek() orelse return error.UnexpectedEnd;
            if (c == ',') {
                self.pos += 1;
                continue;
            }
            if (c == ']') {
                self.pos += 1;
                return Value{ .array = try items.toOwnedSlice(self.allocator) };
            }
            return error.InvalidJson;
        }
    }

    fn parseObject(self: *Parser, depth: usize) Error!Value {
        self.pos += 1; // '{'
        var entries: std.ArrayList(Value.Entry) = .empty;
        errdefer {
            for (entries.items) |e| {
                self.allocator.free(e.key);
                e.value.deinit(self.allocator);
            }
            entries.deinit(self.allocator);
        }
        self.skipWs();
        if (self.peek() == '}') {
            self.pos += 1;
            return Value{ .object = try entries.toOwnedSlice(self.allocator) };
        }
        while (true) {
            self.skipWs();
            if (self.peek() != '"') return error.InvalidJson;
            const key = try self.parseString();
            errdefer self.allocator.free(key);
            // Duplicate-key rejection.
            for (entries.items) |e| {
                if (std.mem.eql(u8, e.key, key)) return error.DuplicateKey;
            }
            self.skipWs();
            if (self.peek() != ':') return error.InvalidJson;
            self.pos += 1;
            self.skipWs();
            const val = try self.parseValue(depth);
            try entries.append(self.allocator, .{ .key = key, .value = val });
            self.skipWs();
            const c = self.peek() orelse return error.UnexpectedEnd;
            if (c == ',') {
                self.pos += 1;
                continue;
            }
            if (c == '}') {
                self.pos += 1;
                return Value{ .object = try entries.toOwnedSlice(self.allocator) };
            }
            return error.InvalidJson;
        }
    }
};

/// Parse strict JSON. The returned value owns allocated memory (strings,
/// arrays, objects); call `value.deinit(allocator)` when done.
pub fn parse(allocator: Allocator, input: []const u8) Error!Value {
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidUnicode;
    var p = Parser{ .allocator = allocator, .input = input };
    p.skipWs();
    const v = try p.parseValue(0);
    p.skipWs();
    if (p.pos != input.len) return error.InvalidJson; // trailing bytes
    return v;
}

// --- Canonical encoding ---

fn appendJsonString(allocator: Allocator, out: *std.ArrayList(u8), s: []const u8) Error!void {
    try out.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x08 => try out.appendSlice(allocator, "\\b"),
            0x0c => try out.appendSlice(allocator, "\\f"),
            else => {
                if (c < 0x20) {
                    const hex = "0123456789abcdef";
                    try out.appendSlice(allocator, "\\u00");
                    try out.append(allocator, hex[c >> 4]);
                    try out.append(allocator, hex[c & 0xf]);
                } else {
                    try out.append(allocator, c);
                }
            },
        }
    }
    try out.append(allocator, '"');
}

fn writeCanonical(allocator: Allocator, out: *std.ArrayList(u8), v: Value) Error!void {
    switch (v) {
        .null => try out.appendSlice(allocator, "null"),
        .bool => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
        .number => |s| try out.appendSlice(allocator, s),
        .string => |s| try appendJsonString(allocator, out, s),
        .array => |items| {
            try out.append(allocator, '[');
            for (items, 0..) |item, i| {
                if (i != 0) try out.append(allocator, ',');
                try writeCanonical(allocator, out, item);
            }
            try out.append(allocator, ']');
        },
        .object => |entries| {
            // Deterministic: keys sorted bytewise.
            const sorted = try allocator.dupe(Value.Entry, entries);
            defer allocator.free(sorted);
            std.sort.pdq(Value.Entry, sorted, {}, struct {
                fn lt(_: void, a: Value.Entry, b: Value.Entry) bool {
                    return std.mem.order(u8, a.key, b.key) == .lt;
                }
            }.lt);
            try out.append(allocator, '{');
            for (sorted, 0..) |e, i| {
                if (i != 0) try out.append(allocator, ',');
                try appendJsonString(allocator, out, e.key);
                try out.append(allocator, ':');
                try writeCanonical(allocator, out, e.value);
            }
            try out.append(allocator, '}');
        },
    }
}

/// Canonical re-encoding: object keys sorted, no insignificant whitespace.
/// Caller owns the result.
pub fn canonical(allocator: Allocator, v: Value) Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try writeCanonical(allocator, &out, v);
    return out.toOwnedSlice(allocator);
}

// --- Tests ---

test "parse scalars and containers" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(std.testing.allocator);
    const v = try parse(std.testing.allocator,
        \\{"a": 1, "b": [true, false, null, "x", -2.5e3], "c": {"d": ""}}
    );
    defer v.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(?i64, null), null);
    const a = v.get("a").?;
    try std.testing.expectEqualStrings("1", a.asNumberText().?);
    const b = v.get("b").?.asArray().?;
    try std.testing.expectEqual(@as(usize, 5), b.len);
    try std.testing.expect(b[0].asBool().?);
    try std.testing.expect(!b[1].asBool().?);
    try std.testing.expect(b[2] == .null);
    try std.testing.expectEqualStrings("x", b[3].asString().?);
    try std.testing.expectEqualStrings("-2.5e3", b[4].asNumberText().?);
    const d = v.get("c").?.get("d").?;
    try std.testing.expectEqualStrings("", d.asString().?);
    _ = &buf;
}

test "parse rejects malformed input" {
    const bad = [_][]const u8{
        "", // empty
        "{", // truncated
        "[1,]", // trailing comma
        "{\"a\":1,}", // trailing comma
        "{a:1}", // unquoted key
        "01", // leading zero (trailing bytes)
        "+1", // leading plus
        ".5", // missing integer part
        "1.", // missing fraction
        "1e", // missing exponent
        "\"\\q\"", // bad escape
        "\"\\u00\"", // truncated escape
        "nul", // truncated literal
        "1 2", // trailing bytes
        "{\"a\":1,\"a\":2}", // duplicate key
        "\"\\ud800\"", // lone high surrogate
        "\"\\udc00\"", // lone low surrogate
    };
    for (bad) |input| {
        // Strict parser must reject every one of these; the exact error
        // variant does not matter, only that no value comes back.
        if (parse(std.testing.allocator, input)) |val| {
            val.deinit(std.testing.allocator);
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

test "parse string escapes" {
    const v = try parse(std.testing.allocator, "\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\"");
    defer v.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("a\"b\\c/d\u{8}\u{c}\n\r\t", v.asString().?);
}

test "parse utf8 escapes" {
    const v = try parse(std.testing.allocator, "\"\\u0041\\u00e9\\ud83d\\ude00\"");
    defer v.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("Aé\u{1F600}", v.asString().?);
}

test "canonical sorts keys and is deterministic" {
    const v = try parse(std.testing.allocator, "{\"b\":2,\"a\":[{\"z\":1,\"y\":2}],\"c\":null}");
    defer v.deinit(std.testing.allocator);
    const c1 = try canonical(std.testing.allocator, v);
    defer std.testing.allocator.free(c1);
    try std.testing.expectEqualStrings("{\"a\":[{\"y\":2,\"z\":1}],\"b\":2,\"c\":null}", c1);

    // Same content, different key order/whitespace upstream -> identical canonical bytes.
    const v2 = try parse(std.testing.allocator, " { \"c\" : null , \"b\" : 2 , \"a\" : [ { \"y\" : 2 , \"z\" : 1 } ] } ");
    defer v2.deinit(std.testing.allocator);
    const c2 = try canonical(std.testing.allocator, v2);
    defer std.testing.allocator.free(c2);
    try std.testing.expectEqualStrings(c1, c2);
}

test "canonical escapes control chars minimally" {
    const v = try parse(std.testing.allocator, "\"a\\u0000b\\tc\\\"d\"");
    defer v.deinit(std.testing.allocator);
    const c = try canonical(std.testing.allocator, v);
    defer std.testing.allocator.free(c);
    try std.testing.expectEqualStrings("\"a\\u0000b\\tc\\\"d\"", c);
}

test "depth limit" {
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(std.testing.allocator);
    var i: usize = 0;
    while (i < max_depth + 5) : (i += 1) try deep.append(std.testing.allocator, '[');
    while (i != 0) : (i -= 1) try deep.append(std.testing.allocator, ']');
    const r = parse(std.testing.allocator, deep.items);
    try std.testing.expectError(error.DepthExceeded, r);
}
