const std = @import("std");
const carl = @import("carl");

const log = std.log.scoped(.cli);

/// Configure std.log: show info and above, use default stderr output.
pub const std_options: std.Options = .{
    .log_level = .debug,
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    try carl.secp.init(init.io);

    const args = try init.minimal.args.toSlice(init.arena.allocator());

    const nostr_ctx: carl.nostr_config.Context = .{
        .io = init.io,
        .home = init.environ_map.get("HOME"),
        .xdg_config_home = init.environ_map.get("XDG_CONFIG_HOME"),
    };

    const carl_dir = init.environ_map.get("CARL_DIR");

    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &stdout_buffer);
    const stdout = &stdout_writer.interface;
    defer stdout.flush() catch {};

    if (args.len < 2) {
        printUsage(init.io);
        std.process.exit(1);
    }

    const command = args[1];

    if (std.mem.eql(u8, command, "--help") or std.mem.eql(u8, command, "-h") or std.mem.eql(u8, command, "help")) {
        printUsage(init.io);
        std.process.exit(0);
    } else if (std.mem.eql(u8, command, "--version") or std.mem.eql(u8, command, "-V") or std.mem.eql(u8, command, "version")) {
        try stdout.print("carl 0.3.2\n", .{});
        try stdout.flush();
        std.process.exit(0);
    } else if (std.mem.eql(u8, command, "info")) {
        if (args.len < 3) {
            log.err("usage: carl info <file.torrent>", .{});
            std.process.exit(1);
        }
        try cmdInfo(init.io, allocator, stdout, args[2]);
    } else if (std.mem.eql(u8, command, "announce")) {
        if (args.len < 3) {
            log.err("usage: carl announce <file.torrent>", .{});
            std.process.exit(1);
        }
        try cmdAnnounce(init.io, allocator, stdout, args[2], parseProxy(args[3..]));
    } else if (std.mem.eql(u8, command, "download")) {
        if (args.len < 3) {
            log.err("usage: carl download <source> [--output-dir <dir>] [--port <port>] [--peer host:port]...", .{});
            std.process.exit(1);
        }
        // Reassemble magnet URIs that the shell may have split on '&'.
        // e.g. magnet:?xt=...&dn=... becomes multiple argv entries when unquoted.
        // Note: consumed fragments remain in args[3..] but are harmless —
        // parseFlag only matches "--output-dir" / "--port" which can't collide.
        // `source` is either a borrowed argv slice (non-magnet) or an owned
        // reassembled buffer (magnet split on '&' by the shell); only free the
        // latter.
        var source_owned = false;
        const source = blk: {
            if (!std.mem.startsWith(u8, args[2], "magnet:")) break :blk args[2];
            var parts: std.ArrayList(u8) = .empty;
            defer parts.deinit(allocator);
            parts.appendSlice(allocator, args[2]) catch @panic("OOM");
            for (args[3..]) |a| {
                if (std.mem.startsWith(u8, a, "--")) break;
                parts.append(allocator, '&') catch @panic("OOM");
                parts.appendSlice(allocator, a) catch @panic("OOM");
            }
            source_owned = true;
            break :blk @as([]const u8, allocator.dupe(u8, parts.items) catch @panic("OOM"));
        };
        defer if (source_owned) allocator.free(source);
        // Default to the unified carl work dir (shared with the daemon/GUI)
        // so downloads from any frontend land in one reseedable place.
        var output_dir_owned: ?[]u8 = null;
        defer if (output_dir_owned) |d| allocator.free(d);
        const output_dir = parseFlag(args[3..], "--output-dir") orelse blk: {
            output_dir_owned = try carl.workdir.ensure(
                nostr_ctx,
                allocator,
                carl_dir,
            );
            break :blk @as([]const u8, output_dir_owned.?);
        };
        const port = parsePort(args[3..]);
        const want_nostr = parseFlagPresent(args[3..], "--nostr");
        const want_seed = parseFlagPresent(args[3..], "--seed");
        // Explicit peer handoff (repeatable `--peer host:port`): dial peers
        // directly with no tracker/DHT/discovery needed — the fixture E2E
        // route and the operator handoff route. `.onion` hosts dial through
        // --proxy (SOCKS5 with remote DNS).
        var cli_peers: std.ArrayList([]const u8) = .empty;
        defer cli_peers.deinit(allocator);
        {
            var i: usize = 0;
            while (i + 1 < args[3..].len) : (i += 1) {
                if (std.mem.eql(u8, args[3 + i], "--peer")) {
                    try cli_peers.append(allocator, args[3 + i + 1]);
                }
            }
        }
        try cmdDownload(nostr_ctx, init.io, allocator, source, output_dir, port, parseProxy(args[3..]), want_nostr, want_seed, cli_peers.items);
    } else if (std.mem.eql(u8, command, "seed")) {
        if (args.len < 3) {
            log.err("usage: carl seed <file.torrent> [data-dir] [--port p] [--nostr] [--external-ip ip] [--tor-seed] [--tor-control addr] [--tor-cookie path] [--tor-key path] [--tor-onion-port p] [--tor-socks url] [--i2p-seed] [--i2p-sam host:port] [--description \"...\"]", .{});
            std.process.exit(1);
        }
        // data-dir is optional: when omitted (next arg is a flag or absent),
        // seed from the unified carl work dir — the same directory downloads
        // land in, so anything dropped there reseeds without extra arguments.
        const has_data_dir = args.len >= 4 and !std.mem.startsWith(u8, args[3], "--");
        const flag_args = if (has_data_dir) args[4..] else args[3..];
        var data_dir_owned: ?[]u8 = null;
        defer if (data_dir_owned) |d| allocator.free(d);
        const data_dir: []const u8 = if (has_data_dir) args[3] else blk: {
            data_dir_owned = try carl.workdir.ensure(
                nostr_ctx,
                allocator,
                carl_dir,
            );
            break :blk data_dir_owned.?;
        };
        const port = parsePort(flag_args);
        const want_nostr = parseFlagPresent(flag_args, "--nostr");
        const tor_seed = parseFlagPresent(flag_args, "--tor-seed");
        const external_ip = parseFlag(flag_args, "--external-ip");
        const description = parseFlag(flag_args, "--description") orelse "";
        const tor_control = parseFlag(flag_args, "--tor-control") orelse "127.0.0.1:9051";
        const tor_cookie = parseFlag(flag_args, "--tor-cookie");
        const tor_onion_port: u16 = parsePortFlag(flag_args, "--tor-onion-port", 80);
        const tor_socks_url = parseFlag(flag_args, "--tor-socks") orelse "socks5h://127.0.0.1:9050";
        const tor_key_path = parseFlag(flag_args, "--tor-key");
        const i2p_seed = parseFlagPresent(flag_args, "--i2p-seed");
        const i2p_sam_addr = parseFlag(flag_args, "--i2p-sam") orelse "127.0.0.1:7656";
        try cmdSeed(nostr_ctx, init.io, allocator, args[2], data_dir, port, parseProxy(flag_args), want_nostr, tor_seed, i2p_seed, i2p_sam_addr, external_ip, description, .{
            .control_addr = tor_control,
            .cookie_path = tor_cookie,
            .onion_port = tor_onion_port,
            .socks_url = tor_socks_url,
            .key_path = tor_key_path,
        });
    } else if (std.mem.eql(u8, command, "create")) {
        if (args.len < 3) {
            log.err("usage: carl create <file-or-dir> [-o out.torrent] [-t tracker]... [--comment \"...\"] [--piece-length bytes]", .{});
            std.process.exit(1);
        }
        try cmdCreate(
            init.io,
            allocator,
            stdout,
            args[2],
            args[3..],
        );
    } else if (std.mem.eql(u8, command, "search")) {
        if (args.len < 3) {
            log.err("usage: carl search <query> [--limit <n>] [--relay <url>]", .{});
            std.process.exit(1);
        }
        const limit = parseUnsignedFlag(args[3..], "--limit", 50);
        const single_relay = parseFlag(args[3..], "--relay");
        try cmdSearch(
            nostr_ctx,
            allocator,
            stdout,
            args[2],
            limit,
            single_relay,
            parseProxy(args[3..]),
        );
    } else if (std.mem.eql(u8, command, "follow")) {
        if (args.len < 3) {
            log.err("usage: carl follow <npub|pubkey-hex> [--route direct|i2p] [--dir d] [--i2p-sam host:port] [--external-ip ip] [--interval secs]", .{});
            std.process.exit(1);
        }
        try cmdFollow(nostr_ctx, allocator, args[2], args[3..]);
    } else if (std.mem.eql(u8, command, "drive")) {
        try cmdDrive(nostr_ctx, allocator, args[2..]);
    } else if (std.mem.eql(u8, command, "nostr-keygen")) {
        try cmdNostrKeygen(nostr_ctx, allocator, stdout);
    } else if (std.mem.eql(u8, command, "whoami")) {
        try cmdWhoami(nostr_ctx, allocator, stdout);
    } else if (std.mem.eql(u8, command, "daemon")) {
        try cmdDaemon(init.io, nostr_ctx, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "bootstrap-show")) {
        try cmdBootstrapShow(nostr_ctx, allocator, stdout);
    } else if (std.mem.eql(u8, command, "bootstrap-import")) {
        if (args.len < 3) {
            log.err("usage: carl bootstrap-import <record.btr>", .{});
            std.process.exit(1);
        }
        try cmdBootstrapImport(nostr_ctx, allocator, stdout, args[2]);
    } else if (std.mem.eql(u8, command, "bootstrap-gen")) {
        try cmdBootstrapGen(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "mirror")) {
        try cmdMirror(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "hf-import")) {
        try cmdHfImport(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "hf-diff")) {
        try cmdHfDiff(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "hf-show")) {
        try cmdHfShow(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "hf-avail")) {
        try cmdHfAvail(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "hf-adopt")) {
        try cmdHfAdopt(init.io, nostr_ctx, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "anchor-root")) {
        try cmdAnchorRoot(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "anchor-proof")) {
        try cmdAnchorProof(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "anchor-record")) {
        try cmdAnchorRecord(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "anchor-check")) {
        try cmdAnchorCheck(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "trust-show")) {
        try cmdTrustShow(nostr_ctx, allocator, stdout);
    } else if (std.mem.eql(u8, command, "trust-import")) {
        if (args.len < 3) {
            log.err("usage: carl trust-import <record.btr>", .{});
            std.process.exit(1);
        }
        try cmdTrustImport(nostr_ctx, allocator, stdout, args[2]);
    } else if (std.mem.eql(u8, command, "trust-gen")) {
        try cmdTrustGen(init.io, nostr_ctx, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "run-gate")) {
        try cmdRunGate(init.io, nostr_ctx, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "offer-sign")) {
        try cmdOfferSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "offer-show")) {
        try cmdOfferShow(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "offer-liveness")) {
        try cmdOfferLiveness(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "schedule")) {
        try cmdSchedule(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "request-sign")) {
        try cmdRequestSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "quote-sign")) {
        try cmdQuoteSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "caps-sign")) {
        try cmdCapsSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "job-status-sign")) {
        try cmdJobStatusSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "receipt-sign")) {
        try cmdReceiptSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "cancel-sign")) {
        try cmdCancelSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "grant-sign")) {
        try cmdGrantSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "replay-sign")) {
        try cmdReplaySign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "replay-show")) {
        try cmdReplayShow(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "request-show")) {
        try cmdRequestShow(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "p4i-commit-sign")) {
        try cmdP4iCommitSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "p4i-reveal-sign")) {
        try cmdP4iRevealSign(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "p4i-round")) {
        try cmdP4iRound(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "p4i-round-verify")) {
        try cmdP4iRoundVerify(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "p4i-verify")) {
        try cmdP4iVerifyEnvelope(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "replay-report-mint")) {
        try cmdReplayReportMint(init.io, allocator, stdout, args[2..]);
    } else if (std.mem.eql(u8, command, "replay-report-show")) {
        try cmdReplayReportShow(init.io, allocator, stdout, args[2..]);
    } else {
        log.err("unknown command: {s}", .{command});
        std.process.exit(1);
    }
}

fn printUsage(io: std.Io) void {
    std.Io.File.stderr().writeStreamingAll(io,
        \\usage: carl <command> [args]
        \\
        \\commands:
        \\  info <file.torrent>                              show torrent metadata
        \\  announce <file.torrent> [--proxy url]            query tracker for peers
        \\  download <source> [--output-dir d] [--port p] [--proxy url] [--nostr] [--seed] [--peer host:port]
        \\           source: file.torrent, magnet:?..., or http(s):// URL
        \\           --output-dir: defaults to the carl work dir (see below)
        \\           --nostr: also subscribe to nostr peer-announce events
        \\           --seed: keep seeding after the download completes
        \\                   (default: exit once the download is done)
        \\           --peer: explicit peer handoff, repeatable; IPv4 dialed
        \\                   directly, .onion dialed via --proxy (no tracker/
        \\                   DHT/discovery needed); re-dialed on the
        \\                   periodic zero-peer discovery tick
        \\  seed <file.torrent> [data-dir] [--port p] [--proxy url] [--nostr] [--external-ip <ip>]
        \\           [--tor-seed] [--tor-control host:port] [--tor-cookie path]
        \\           [--tor-onion-port p] [--tor-socks url]
        \\           [--i2p-seed] [--i2p-sam host:port] [--description "..."]
        \\           data-dir: defaults to the carl work dir (see below)
        \\           --nostr: publish NIP-35 torrent event + peer-announce
        \\           --external-ip: public IPv4 for peer-announce (classic seeding)
        \\           --tor-seed: hidden service via Tor ControlPort; the
        \\                       .onion endpoint is logged for `--peer`
        \\                       handoffs; add --nostr to also publish it
        \\           --tor-key:  persist the v3 key blob to a file; the .onion
        \\                       address stays stable across seed restarts
        \\                       (created on first run if missing)
        \\           --i2p-seed: inbound I2P seed via SAM (stable .b32.i2p);
        \\                       add --nostr to publish it. SAM bridge from
        \\                       --i2p-sam (default 127.0.0.1:7656)
        \\  create <file-or-dir> [-o out.torrent] [-t tracker]... [--comment "..."] [--piece-length bytes]
        \\           build a .torrent from a file or directory (multi-file).
        \\           -t may repeat; trackers are optional (Nostr/DHT discovery).
        \\           -o defaults to <name>.torrent in the current directory.
        \\  search <query> [--limit n] [--relay <wss://...>]
        \\           search nostr relays for kind-2003 torrent events
        \\  follow <npub|pubkey-hex> [--route direct|i2p] [--dir d] [--i2p-sam host:port]
        \\         [--external-ip ip] [--interval secs]
        \\           mirror a publisher: download every torrent they announce on
        \\           nostr (NIP-35) and reseed it, publishing our own
        \\           peer-announce so leechers can dial this mirror.
        \\           --route i2p: download AND reseed over I2P (stable .b32.i2p
        \\           per torrent); --external-ip enables dialable direct announces.
        \\           --dir defaults to <work dir>/follow-<pubkey prefix>.
        \\  drive create <dir> --name <drive> [--route direct|i2p] [--external-ip ip] [--interval secs]
        \\  drive subscribe <npub|pubkey-hex> <drive-name> [--also <npub>]... [--dir d]
        \\         [--route direct|i2p] [--interval secs]
        \\           shared drives over nostr: `create` watches a flat folder and
        \\           publishes every file in it as a torrent plus a kind-30035
        \\           (NIP-33) drive index; `subscribe` mirrors a publisher's drive
        \\           into --dir (default <work dir>/drive-<pubkey prefix>-<name>),
        \\           converging on every index update (removals are quarantined
        \\           to .carl-drive/.trash, never unlinked). --also adds extra
        \\           writer pubkeys (multi-writer, last-writer-wins per path).
        \\           --external-ip (create): routable IPv4 for direct-route
        \\           peer-announces (like `carl follow`); without it a direct
        \\           publisher seeds but is not dialable.
        \\  nostr-keygen                                     generate a fresh nostr key
        \\  whoami                                           print the configured identity's npub
        \\  bootstrap-show                                   show the active onion bootstrap record
        \\           (relays, signer, trust keys, expiry, source: bundled|imported)
        \\  bootstrap-import <record.btr>                    import a signed bootstrap record
        \\           (trust-gated: signer must be pinned by the active record; no app update)
        \\  bootstrap-gen [--relay <v3.onion>]... [--sk <hex> | --sk-out <file>]
        \\         [--trust-key <hex>]... [--trust-sk-out <file>]
        \\         [--expires-in-days <n>] [--out <record.btr>]
        \\           sign a new bootstrap record (operator tool: rotations and
        \\           user-supplied bootstraps). Generates missing keys and writes
        \\           their secrets to the --*-out files (0600); keep them safe.
        \\  trust-show                                           show the active operator trust record
        \\             (epoch, pinned keys, revoked keys, expiry, source: bundled|imported)
        \\  trust-import <record.btr>                            import a signed trust-keys rotation
        \\             (gated: signer pinned by the active record, epoch AND published_at
        \\             strictly newer, no revoked key re-pinned, not expired)
        \\  trust-gen [--sk <hex|file> | --sk-out <file>]
        \\           [--add-key <hex>]... [--revoke-key <hex>]...
        \\           [--epoch <n>] [--expires-in-days <n>] [--out <record.btr>]
        \\             mint a trust-keys rotation: carries the active pinned set and
        \\             the cumulative revoked set forward; the signer is pinned
        \\             automatically. Revocation is permanent (monotone set).
        \\  mirror init <manifest.btr> --store <dir> [--descriptor <path>]...
        \\         [--discovery <path>]... --sk <file|64hex>
        \\           initialize a signed mirror store from a release manifest
        \\           (manifest.zig wire bytes): signer binding is enforced and
        \\           the store's snapshot/manifest/descriptors are written.
        \\  mirror publish <manifest.btr> --store <dir> --sk <file|64hex>
        \\           publish a new manifest revision into an existing store:
        \\           manifest.btr is replaced atomically and the repo's release
        \\           ref in snapshot.btr is updated (latest revision wins).
        \\  mirror serve --store <dir> [--port p] [--onion <v3.onion>]
        \\           serve the store over HTTP on 127.0.0.1 (default port 8317):
        \\           /, /health, /manifest.json, /manifest.btr, /snapshot.btr,
        \\           /descriptors[/<name>], /discovery/<hash>.btr, /files/<rel>.
        \\           --onion marks the mirror's own hidden-service endpoint so
        \\           discovery records are overlaid with it on the wire.
        \\           --sk accepts a 64-char hex key or a path to a key file.
        \\  hf-import <repo-id>... [--store dir] [--api-base url] [--revision ref]
        \\         [--token t] [--no-verify]
        \\           HF catalog importer — the ONLY component allowed to talk to
        \\           Hugging Face directly (spec §2/§3); runs standalone as an
        \\           operator tool. Replicates repo ids, immutable upstream git
        \\           commit ids, license metadata, card presence+digest, status,
        \\           and file paths+sizes into a canonical bencode snapshot
        \\           (<store>/snapshot-<unix>.btr + latest.btr). `complete=true`
        \\           is only ever set after a real second-pass upstream
        \\           comparison; --no-verify leaves it false with a note.
        \\           Missing (404/restricted/fetch error) and unknown (license/
        \\           size unknown) entries are exposed per-repo with reasons.
        \\  hf-diff [repo-id]... [--store dir] [--api-base url]
        \\           re-fetch the stored snapshot's repos (or given ids) and
        \\           report ADDED/REMOVED/CHANGED + fresh= vs upstream.
        \\  hf-show [--store dir]
        \\           print the stored snapshot summary (time, coverage,
        \\           complete/note, missing/unknown, per-repo lines).
        \\  hf-avail <repo-id>... [--store dir]
        \\           redistribution availability gate (spec §3): per-repo
        \\           verdict against the stored snapshot — available |
        \\           deleted | restricted | gated | private | disabled |
        \\           unknown | not_covered — with snapshot freshness
        \\           (snapshot_time, age, complete). Only `available`
        \\           permits NEW redistribution; already-reseeded bytes are
        \\           not recalled. Exit 0 if every queried repo is
        \\           available, else 3 (run-gate consumable).
        \\  hf-adopt --manifest <envelope.btr> --cache <hf-cache-root>
        \\           --store <dir> [--trust-record <record.btr>]
        \\           zero-redownload reuse (spec S3): adopt EXISTING
        \\           verified HF cache bytes (HF layout:
        \\           <cache>/models--<org>--<name>/snapshots/<rev>/<path>)
        \\           into the content-addressed object store. Cache bytes
        \\           are length+SHA-256 verified against the TRUSTED
        \\           manifest (envelope signature + pinned signer), then
        \\           atomically admitted as immutable objects with a
        \\           source=hf-cache admission record — the mutable cache
        \\           path is never trusted or mutated. The run gate then
        \\           adopts them with zero re-download. Corrupt cache
        \\           bytes are reported and never admitted (exit 1).
        \\  anchor-root <manifest.btr>... [--network mainnet|regtest]
        \\           build the Qwencoin batch commitment: domain-separated
        \\           leaves (SHA-256 of each canonical manifest digest),
        \\           sorted/deduped Merkle tree, batch root + on-chain
        \\           payload (CARLB1||SHA-256(domain||net||count||root)).
        \\  anchor-proof <manifest.btr>... --index N --out FILE
        \\           leaf→anchor inclusion proof for sorted leaf index N,
        \\           written as a bencode proof file.
        \\  anchor-record --root HEX --leaves N --network S --block-ref N
        \\           --block-id HEX --anchored-at N --required-depth N
        \\           --sk <file|64hex> --out FILE
        \\           build+sign an anchor record (sig key excluded from the
        \\           signing bytes; strict canonical wire format).
        \\  anchor-check <record.btr> <proof.btr> --head-height N
        \\           [--block-at-record HEX] [--manifest manifest.btr]
        \\           separately validated inclusion status (spec §3/§6):
        \\           confirmed | pending | stale | reorged | invalid_proof |
        \\           leaf_not_included | invalid_record. Exit 0 iff
        \\           confirmed (the ONLY admissible state — a hash on chain
        \\           is never sufficient by itself).
        \\  run-gate --manifest <envelope.btr> --record <record.btr> --proof <proof.btr>
        \\           --head-height N --store <dir> [--source <base-url>]...
        \\           [--block-at-record HEX] [--trust-record <record.btr>]
        \\           [--profile <profile.btr>] [--hf-store <dir>]
        \\           [--fast-adopt] [--free-bytes N]
        \\           the run gate (spec S3): resolve the TRUSTED manifest
        \\           (envelope signature + pinned signer) and the anchor
        \\           inclusion (only `confirmed` is admissible) then adopt or
        \\           fetch every required file, validate full-file
        \\           SHA-256+length, atomically admit immutable
        \\           content-addressed objects (<store>/objects/<sha256>) and
        \\           print the EXACT objects for the runner to open.
        \\           --source repeats mirror origins, tried in order
        \\           (corrupt bytes from one source are discarded and the
        \\           next is used: retry, never bypass). Corrupt stored
        \\           objects are quarantined, never run. Exit 0 on
        \\           admission; 3 = manifest not anchor-admissible;
        \\           1 = any other explicit gate failure.
        \\  offer-sign --endpoint <v3.onion[:port]> --run-profile-id HEX64
        \\           --model-digest HEX64 [--tool NAME]... [--context-limit N]
        \\           [--price N] [--currency CODE] [--payout ADDR]
        \\           [--verification-profile TOKEN] [--expires-in-days N | --expires-at EPOCH]
        \\           [--concurrency N] (--sk HEX64 | --sk-file PATH) [--out offer.btr]
        \\           the worker offer (spec S5 "Advertise"): a SHORT-LIVED,
        \\           BIP-340 SELF-SIGNED record: the signing key IS the
        \\           worker identity. Onion endpoint only (clearnet rejected);
        \\           strict field validation; writes the wire .btr and prints
        \\           offer_id + worker_key.
        \\  offer-show <offer.btr>
        \\           decode + VERIFY the self-signature, print every field,
        \\           offer_id, and expiry status. Exit 0 valid+live; 1 bad
        \\           signature/decode; 3 expired.
        \\  offer-liveness <offer.btr> --proxy socks5h://127.0.0.1:9050
        \\           [--state <path>] [--min-interval <secs>]
        \\           probe http://<endpoint>/health over onion through the
        \\           SOCKS proxy, rate-limited (cached verdict reused within
        \\           min-interval, default 300s; verdicts bound to the worker
        \\           key). Tor/SOCKS down = check cannot run = exit 1 failing
        \\           closed (distinct from worker-down). Exit 0 alive; 3 dead.
        \\  schedule --model-digest HEX64 --offer offer.btr [--offer ...]
        \\           [--verification-profile TOKEN] [--run-profile-id HEX64]
        \\           [--tool NAME]... [--context-used N] [--output-reserve N]
        \\           [--billing free|paid --price-ceiling N --currency CODE]
        \\           [--capacity WORKER_HEX64=N]... [--warm WORKER_HEX64]...
        \\           [--queue interactive|batch]
        \\           [--session-key HEX64 --sticky-file PATH]
        \\           the scheduler (spec S5 "Schedule"): pick ONE worker for an
        \\           explicit model + verification mode over a pool of signed
        \\           offers. Exact model match, context headroom (used+reserve
        \\           <= context_limit), capacity (in_flight < concurrency;
        \\           unknown capacity excluded), price ceiling (opt-in), warm
        \\           preference, sticky multi-turn (session -> worker binding
        \\           persisted atomically). Never a silent reroute or model
        \\           switch. Exit 0 scheduled (prints worker_key/offer_id/
        \\           endpoint/is_sticky/is_warm_preference/context_headroom/
        \\           queue_class); 3 structured capacity error (per-reason
        \\           exclusion breakdown + retry_after_epoch +
        \\           all_capacity_only); 1 bad args/offer file.
        \\  daemon [--port p] [--bt-port p] [--route direct|proxy|tor|i2p] [--socks url]
        \\         [--i2p-sam host:port] [--download-dir d] [--token tok] [--parent-pid pid]
        \\         [--tor-control host:port] [--tor-cookie path] [--tor-onion-port p]
        \\           run a localhost HTTP+WebSocket API for the desktop GUI.
        \\           --route i2p connects peers over native I2P (SAM v3); set the
        \\           SAM bridge with --i2p-sam (default 127.0.0.1:7656). See docs/i2p.md.
        \\           --tor-* configure the ControlPort used to create hidden
        \\           services for tor-route seeds (default 127.0.0.1:9051).
        \\           binds 127.0.0.1 only; every request needs the printed token
        \\           (X-Carl-Token header, or ?token= for the /ws upgrade).
        \\
        \\  --proxy url   route peers and HTTP trackers through a proxy. Forms:
        \\                socks5h://[user:pass@]host:port  (remote DNS, no leak)
        \\                socks5://[user:pass@]host:port   (local DNS)
        \\                http://[user:pass@]host:port     (HTTP CONNECT)
        \\                When set, DHT, UDP trackers, web seeds, and incoming
        \\                peers are disabled for anonymity.
        \\
        \\  work dir      the shared download + seed directory used by the CLI,
        \\                daemon, and desktop app when no directory is given:
        \\                $CARL_DIR, else the GUI's persisted download folder
        \\                setting, else ~/Downloads/carl. Drop a file there and
        \\                `carl seed <file.torrent>` (or the app) can reseed it.
        \\
    ) catch {};
}

fn readTorrent(io: std.Io, allocator: std.mem.Allocator, path: []const u8) carl.metainfo.Metainfo {
    const data = std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(10 * 1024 * 1024),
    ) catch |err| {
        log.err("cannot read '{s}': {}", .{ path, err });
        std.process.exit(1);
    };
    defer allocator.free(data);

    return carl.metainfo.parse(allocator, data) catch |err| {
        log.err("invalid torrent file: {}", .{err});
        std.process.exit(1);
    };
}

fn cmdInfo(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, path: []const u8) !void {
    const mi = readTorrent(io, allocator, path);
    defer mi.deinit(allocator);

    try stdout.print("name:         {s}\n", .{mi.name});
    try stdout.print("announce:     {s}\n", .{mi.announce});
    try stdout.print("piece length: {d}\n", .{mi.piece_length});
    try stdout.print("pieces:       {d}\n", .{mi.pieces.len / 20});

    if (mi.comment) |c| try stdout.print("comment:      {s}\n", .{c});
    if (mi.created_by) |c| try stdout.print("created by:   {s}\n", .{c});
    if (mi.creation_date) |ts| try stdout.print("created:      {d}\n", .{ts});

    const hash = carl.metainfo.infoHash(mi.raw_info);
    try stdout.print("info hash:    ", .{});
    for (hash) |byte| {
        try stdout.print("{x:0>2}", .{byte});
    }
    try stdout.print("\n", .{});

    try stdout.print("\nfiles ({d}):\n", .{mi.files.len});
    for (mi.files) |file| {
        try stdout.print("  ", .{});
        for (file.path, 0..) |comp, j| {
            if (j > 0) try stdout.print("/", .{});
            try stdout.print("{s}", .{comp});
        }
        try stdout.print(" ({d} bytes)\n", .{file.length});
    }
}

fn cmdAnnounce(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, path: []const u8, proxy: ?carl.proxy.Proxy) !void {
    const mi = readTorrent(io, allocator, path);
    defer mi.deinit(allocator);

    const info_hash = carl.metainfo.infoHash(mi.raw_info);

    var peer_id: [20]u8 = undefined;
    @memcpy(peer_id[0..8], "-CA0010-");
    io.random(peer_id[8..]);

    log.info("announcing to {s}...", .{mi.announce});

    const resp = carl.tracker.announce(io, allocator, mi.announce, .{
        .info_hash = info_hash,
        .peer_id = peer_id,
        .port = 6881,
        .uploaded = 0,
        .downloaded = 0,
        .left = 0,
        .compact = true,
        .event = .started,
    }, proxy) catch |err| {
        log.err("tracker announce failed: {}", .{err});
        std.process.exit(1);
    };
    defer resp.deinit(allocator);

    if (resp.failure_reason) |reason| {
        log.err("tracker error: {s}", .{reason});
        std.process.exit(1);
    }

    try stdout.print("interval:     {d}s\n", .{resp.interval});
    if (resp.complete) |c| try stdout.print("seeders:      {d}\n", .{c});
    if (resp.incomplete) |i| try stdout.print("leechers:     {d}\n", .{i});

    try stdout.print("\npeers ({d}):\n", .{resp.peers.len});
    for (resp.peers) |peer| {
        try stdout.print("  {d}.{d}.{d}.{d}:{d}\n", .{
            peer.ip[0], peer.ip[1], peer.ip[2], peer.ip[3], peer.port,
        });
    }
}

fn cmdDownload(ctx: carl.nostr_config.Context, io: std.Io, allocator: std.mem.Allocator, source: []const u8, output_dir: []const u8, port: u16, proxy: ?carl.proxy.Proxy, want_nostr: bool, want_seed: bool, peers: []const []const u8) !void {
    // Tor-down fail-closed gate: the onion-only route must never silently
    // degrade to clearnet. A SOCKS endpoint that refuses connections — or
    // doesn't answer within the probe window (WSL2 mirrored networking does
    // not deliver RST on dead loopback ports; connect hangs instead) — means
    // Tor is down (or never started); exit with a structured error instead of
    // running a session that can never reach a peer. A healthy local Tor
    // accepts the SOCKS greeting in <1ms, so a 5s probe timeout is
    // unambiguously a dead route. Rejections only warn — a live-but-misconfigured
    // proxy can still work once fixed, and the session's dials retry/report.
    if (proxy) |px| {
        const state = carl.proxy.classifySocks5(io, allocator, px, 5).state;
        if (socksStartupFatal(state)) {
            log.err(
                "tor/SOCKS proxy {s}:{d} unreachable ({s}): Tor is down or not listening -- failing closed (onion-only route, no clearnet fallback)",
                .{ px.host, px.port, @tagName(state) },
            );
            std.process.exit(1);
        }
        switch (state) {
            .ok => log.info("SOCKS proxy {s}:{d} reachable", .{ px.host, px.port }),
            .rejected => log.warn("SOCKS proxy {s}:{d} rejected the SOCKS5 handshake; starting anyway", .{ px.host, px.port }),
            .not_running, .timeout => unreachable, // handled by socksStartupFatal above
        }
    }

    if (std.mem.startsWith(u8, source, "magnet:")) {
        // Magnet link
        const ml = carl.magnet.parse(allocator, source) catch |err| {
            log.err("invalid magnet link: {}", .{err});
            std.process.exit(1);
        };
        defer ml.deinit(allocator);

        log.info("magnet link parsed", .{});
        if (ml.name) |n| log.info("name: {s}", .{n});

        var merged_trackers: std.ArrayList([]const u8) = .empty;
        defer {
            for (merged_trackers.items) |t| allocator.free(t);
            merged_trackers.deinit(allocator);
        }
        for (ml.trackers) |t| {
            merged_trackers.append(allocator, try allocator.dupe(u8, t)) catch std.process.exit(1);
        }

        // One NIP-35 lookup feeds BOTH tracker enrichment and the display name,
        // so a bare magnet costs a single relay round-trip here instead of two.
        var nip35_entry: ?carl.nip35.TorrentEntry = null;
        defer if (nip35_entry) |e| e.deinit(allocator);
        if (want_nostr) {
            nip35_entry = fetchNip35Entry(ctx, allocator, ml.info_hash, proxy);
        }

        if (nip35_entry) |entry| {
            var added: usize = 0;
            for (entry.trackers) |t| {
                var dup = false;
                for (merged_trackers.items) |existing| {
                    if (std.mem.eql(u8, existing, t)) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    merged_trackers.append(allocator, try allocator.dupe(u8, t)) catch std.process.exit(1);
                    added += 1;
                }
            }
            if (added > 0 and ml.trackers.len == 0) {
                log.info("enriched magnet with {d} tracker(s) from nostr", .{added});
            }
        }

        const announce = if (merged_trackers.items.len > 0)
            allocator.dupe(u8, merged_trackers.items[0]) catch {
                std.process.exit(1);
            }
        else blk: {
            log.info("no trackers in magnet link, will use DHT and nostr peers", .{});
            break :blk allocator.dupe(u8, "") catch {
                std.process.exit(1);
            };
        };

        // Borrow the title from the still-live nip35_entry; `name` dupes it.
        var display_name: ?[]const u8 = ml.name;
        if (display_name == null) {
            if (nip35_entry) |entry| {
                if (entry.title.len > 0) display_name = entry.title;
            }
        }

        const name = if (display_name) |n|
            allocator.dupe(u8, n) catch {
                std.process.exit(1);
            }
        else
            allocator.dupe(u8, "unknown") catch {
                std.process.exit(1);
            };

        var announce_list: ?[]const []const []const u8 = null;
        if (merged_trackers.items.len > 1) {
            const tier = allocator.alloc([]const u8, merged_trackers.items.len) catch {
                std.process.exit(1);
            };
            for (merged_trackers.items, 0..) |t, i| {
                tier[i] = allocator.dupe(u8, t) catch {
                    std.process.exit(1);
                };
            }
            const tiers = allocator.alloc([]const []const u8, 1) catch {
                std.process.exit(1);
            };
            tiers[0] = tier;
            announce_list = tiers;
        }

        const empty_path = allocator.alloc([]const u8, 1) catch {
            std.process.exit(1);
        };
        empty_path[0] = allocator.dupe(u8, name) catch {
            std.process.exit(1);
        };
        const empty_files = allocator.alloc(carl.metainfo.FileInfo, 1) catch {
            std.process.exit(1);
        };
        empty_files[0] = .{ .length = 0, .path = empty_path };

        const mi = carl.metainfo.Metainfo{
            .announce = announce,
            .announce_list = announce_list,
            .name = name,
            .piece_length = 0,
            .pieces = &.{},
            .files = empty_files,
            .comment = null,
            .creation_date = null,
            .created_by = null,
            .raw_info = &.{},
            .url_list = null,
        };
        defer mi.deinit(allocator);

        std.Io.Dir.cwd().createDirPath(io, output_dir) catch {};
        var session = carl.session.Session.init(
            io,
            ctx,
            allocator,
            mi,
            output_dir,
            .download,
            port,
            proxy,
            .any,
            false,
            null,
            false,
        ) catch |err| {
            log.err("failed to initialize session: {}", .{err});
            std.process.exit(1);
        };
        defer session.deinit();
        session.info_hash = ml.info_hash; // Use magnet's hash, not SHA1("")
        // The resume record is keyed by info hash (record path + identity);
        // keep it in step with the corrected identity, or a magnet session
        // would save/load records under the SHA1("") path.
        session.resume_record.info_hash = ml.info_hash;
        session.metadata_download = carl.extension.MetadataDownload.init(allocator, ml.info_hash);
        session.metadata_only = true;
        session.seed_after_complete = want_seed;

        var discovery_ctx: CliPeerDiscoveryCtx = .{
            .session = &session,
            .nostr_ctx = ctx,
            .peers = peers,
            .want_nostr = want_nostr,
        };

        if (want_nostr or peers.len > 0) {
            session.setPeerDiscovery(
                &discovery_ctx,
                cliRediscoverPeersCb,
            );

            // Dial explicit --peer handoffs first; the discovery callback
            // re-dials them whenever the peer list drops back to zero.
            dialCliPeers(&session, peers);

            if (want_nostr) {
                collectNostrPeers(
                    ctx,
                    allocator,
                    ml.info_hash,
                    &session,
                );
            }
        }
        session.run() catch |err| {
            log.err("session failed: {}", .{err});
            std.process.exit(1);
        };
    } else if (std.mem.startsWith(u8, source, "http://") or std.mem.startsWith(u8, source, "https://")) {
        // HTTP URL
        log.info("downloading torrent from {s}...", .{source});
        const torrent_data = fetchUrl(io, allocator, source, proxy) catch |err| {
            log.err("failed to download torrent: {}", .{err});
            std.process.exit(1);
        };
        defer allocator.free(torrent_data);

        const mi = carl.metainfo.parse(allocator, torrent_data) catch |err| {
            log.err("invalid torrent file: {}", .{err});
            std.process.exit(1);
        };
        defer mi.deinit(allocator);
        startDownload(io, ctx, allocator, mi, output_dir, port, proxy, want_nostr, want_seed, peers);
    } else {
        // File path
        const mi = readTorrent(io, allocator, source);
        defer mi.deinit(allocator);
        startDownload(io, ctx, allocator, mi, output_dir, port, proxy, want_nostr, want_seed, peers);
    }
}

fn startDownload(
    io: std.Io,
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    mi: carl.metainfo.Metainfo,
    output_dir: []const u8,
    port: u16,
    proxy: ?carl.proxy.Proxy,
    want_nostr: bool,
    want_seed: bool,
    peers: []const []const u8,
) void {
    std.Io.Dir.cwd().createDirPath(io, output_dir) catch {};
    var session = carl.session.Session.init(io, ctx, allocator, mi, output_dir, .download, port, proxy, .any, false, null, false) catch |err| {
        log.err("failed to initialize session: {}", .{err});
        std.process.exit(1);
    };
    session.seed_after_complete = want_seed;
    defer session.deinit();
    if (want_nostr or peers.len > 0) {
        const info_hash = carl.metainfo.infoHash(mi.raw_info);
        var discovery_ctx: CliPeerDiscoveryCtx = .{
            .session = &session,
            .nostr_ctx = ctx,
            .peers = peers,
            .want_nostr = want_nostr,
        };
        session.setPeerDiscovery(&discovery_ctx, cliRediscoverPeersCb);
        // Dial explicit --peer handoffs first; the discovery callback re-dials
        // them whenever the peer list drops back to zero. (The old code passed
        // `&session` as the callback ctx — a type confusion — fixed here.)
        dialCliPeers(&session, peers);
        if (want_nostr) collectNostrPeers(ctx, allocator, info_hash, &session);
    }
    session.run() catch |err| {
        log.err("session failed: {}", .{err});
        std.process.exit(1);
    };
}

fn fetchUrl(
    io: std.Io,
    allocator: std.mem.Allocator,
    url: []const u8,
    proxy: ?carl.proxy.Proxy,
) ![]u8 {
    // Route the initial .torrent fetch through the proxy too, so it doesn't
    // leak the real IP. HTTPS torrent URLs are not yet supported over a proxy.
    if (proxy) |px| {
        return carl.proxy.httpGet(io, allocator, px, url, null) catch |err| {
            log.err("HTTP fetch via proxy error: {}", .{err});
            return error.HttpFailed;
        };
    }

    var client: std.http.Client = .{
        .allocator = allocator,
        .io = io,
    };
    defer client.deinit();

    var response_body: std.Io.Writer.Allocating = .init(allocator);
    defer response_body.deinit();

    const result = client.fetch(.{
        .location = .{ .url = url },
        .response_writer = &response_body.writer,
    }) catch |err| {
        log.err("HTTP fetch error: {}", .{err});
        return error.HttpFailed;
    };

    if (result.status != .ok) return error.HttpFailed;

    const data = response_body.written();
    if (data.len == 0) return error.HttpFailed;

    return allocator.dupe(u8, data) catch error.HttpFailed;
}

const TorSeedOptions = struct {
    control_addr: []const u8,
    cookie_path: ?[]const u8,
    onion_port: u16,
    socks_url: []const u8,
    /// Path to a persisted v3 key blob (`ED25519-V3:...`). Re-creating the
    /// service with it keeps the .onion address stable across restarts; a
    /// missing file is created with the freshly generated key on first run.
    key_path: ?[]const u8 = null,
};

fn cmdSeed(
    ctx: carl.nostr_config.Context,
    io: std.Io,
    allocator: std.mem.Allocator,
    torrent_path: []const u8,
    data_dir: []const u8,
    port: u16,
    proxy: ?carl.proxy.Proxy,
    want_nostr: bool,
    tor_seed: bool,
    i2p_seed: bool,
    i2p_sam_addr: []const u8,
    external_ip: ?[]const u8,
    description: []const u8,
    tor_opts: TorSeedOptions,
) !void {
    if (tor_seed and i2p_seed) {
        log.err("--tor-seed and --i2p-seed are mutually exclusive", .{});
        std.process.exit(1);
    }
    const hidden_seed = tor_seed or i2p_seed; // an anonymity-network seed
    if (hidden_seed and proxy != null) {
        log.err("--tor-seed/--i2p-seed and --proxy are mutually exclusive on seed", .{});
        std.process.exit(1);
    }
    if (hidden_seed and external_ip != null) {
        log.err("--tor-seed/--i2p-seed advertise a hidden address; do not pass --external-ip", .{});
        std.process.exit(1);
    }
    if (want_nostr and !hidden_seed and external_ip == null) {
        log.err("--nostr requires --external-ip <ip>, --tor-seed, or --i2p-seed", .{});
        std.process.exit(1);
    }

    const mi = readTorrent(io, allocator, torrent_path);
    defer mi.deinit(allocator);

    var hidden: ?carl.tor_control.HiddenService = null;
    defer if (hidden) |*h| h.deinit();

    // I2P seed: open a SAM session with a stable (persisted) destination, derive
    // the `.b32.i2p`, publish it, and run the session as a loopback seed fed by
    // a SAM STREAM FORWARD — the I2P analog of the Tor hidden-service seed.
    var i2p_session: ?carl.i2p_sam.Session = null;
    defer if (i2p_session) |*s| s.deinit();
    var i2p_host_buf: [carl.i2p_sam.b32_host_len]u8 = undefined;
    if (i2p_seed) {
        const bridge = carl.i2p_sam.parseUrl(i2p_sam_addr) catch {
            log.err("invalid --i2p-sam '{s}'", .{i2p_sam_addr});
            std.process.exit(1);
        };
        var hex: [40]u8 = undefined;
        carl.secp.toHex(&carl.metainfo.infoHash(mi.raw_info), &hex);
        const persisted = carl.i2p_seed.load(ctx, allocator, &hex) catch null;
        defer if (persisted) |p| allocator.free(p);
        var used_persisted = persisted != null;
        const dest: carl.i2p_sam.Session.Dest = if (persisted) |p| .{ .priv = p } else .transient;
        i2p_session = carl.i2p_sam.Session.createWithDest(io, allocator, bridge, "carl-seed", dest) catch |err| blk: {
            // Fall back only on a protocol-level rejection (SAM answered
            // RESULT != OK for our key). Network failures (ConnectFailed,
            // HandshakeFailed) say nothing about the key — retrying transient
            // could succeed on router recovery and quarantine a good key.
            if (persisted == null or err != error.SessionFailed) {
                log.err("i2p SAM session setup failed: {} (is the router running with SAM?)", .{err});
                std.process.exit(1);
            }
            // SAM rejected the persisted key (corrupt-but-plausible blob —
            // length/base64 checks cannot prove a blob is untorn). Fall back
            // to a fresh destination instead of dying in a restart loop: a
            // new address beats no seed.
            log.warn("SAM rejected the persisted i2p destination ({}) — generating a fresh one", .{err});
            used_persisted = false;
            const fresh = carl.i2p_sam.Session.createWithDest(io, allocator, bridge, "carl-seed", .transient) catch |err2| {
                log.err("i2p SAM session setup failed: {} (is the router running with SAM?)", .{err2});
                std.process.exit(1);
            };
            // Only quarantine once the retry succeeded — the first failure
            // was the key, not SAM, so the persisted blob is proven bad.
            carl.i2p_seed.remove(ctx, allocator, &hex);
            break :blk fresh;
        };
        if (!used_persisted) carl.i2p_seed.save(ctx, allocator, &hex, i2p_session.?.destination);
        const host = carl.i2p_sam.b32Address(allocator, i2p_session.?.destination) catch {
            log.err("could not derive the .b32.i2p address", .{});
            std.process.exit(1);
        };
        defer allocator.free(host);
        @memcpy(&i2p_host_buf, host);
        log.info("i2p seed address: {s}", .{host});
    }

    const nostr_proxy: ?carl.proxy.Proxy = if (tor_seed)
        parseTorSocksProxy(tor_opts.socks_url)
    else
        null;

    // Hidden seeds create their address regardless of --nostr: with --nostr
    // it is published to relays; without it the address is only logged
    // (handoff E2E / operator-dialed seeds dial it via `--peer`).
    if (want_nostr or tor_seed or i2p_seed) {
        if (tor_seed) {
            // --tor-key persistence: an existing key file re-creates the
            // hidden service with the SAME .onion address across restarts;
            // a fresh service writes its key blob there for the next run.
            var key_blob: ?[]const u8 = null;
            if (tor_opts.key_path) |kp| {
                if (std.Io.Dir.cwd().readFileAlloc(io, kp, allocator, .limited(4096))) |raw| {
                    // dupe BEFORE freeing: `trimmed` points inside `raw`.
                    const trimmed = std.mem.trimEnd(u8, raw, " \t\r\n");
                    const copy = try allocator.dupe(u8, trimmed);
                    allocator.free(raw);
                    if (copy.len > 0) key_blob = copy;
                } else |err| {
                    if (err != error.FileNotFound) {
                        log.warn("--tor-key '{s}' unreadable ({}); generating a fresh key", .{ kp, err });
                    }
                }
            }
            errdefer if (key_blob) |kb| allocator.free(kb);
            hidden = carl.tor_control.addOnion(io, allocator, .{
                .home = ctx.home,
                .control_addr = tor_opts.control_addr,
                .cookie_path = tor_opts.cookie_path,
                .local_port = port,
                .onion_port = tor_opts.onion_port,
                .existing_key = key_blob,
            }) catch |err| {
                log.err("tor hidden service setup failed: {}", .{err});
                std.process.exit(1);
            };
            if (tor_opts.key_path) |kp| {
                if (key_blob == null) {
                    if (hidden.?.private_key) |pk| {
                        if (std.Io.Dir.cwd().createFile(io, kp, .{ .truncate = true })) |kf| {
                            defer kf.close(io);
                            kf.writeStreamingAll(io, pk) catch {};
                            kf.writeStreamingAll(io, "\n") catch {};
                            log.info("tor hidden-service key persisted to {s}", .{kp});
                        } else |err| {
                            log.warn("--tor-key '{s}' not written ({}); the .onion address will change on restart", .{ kp, err });
                        }
                    }
                } else {
                    allocator.free(key_blob.?);
                    key_blob = null;
                }
            }
            log.info(
                "tor seed endpoint {s}:{d} (leechers: --proxy {s} --peer {s}:{d})",
                .{ hidden.?.onion_host, hidden.?.onion_port, tor_opts.socks_url, hidden.?.onion_host, hidden.?.onion_port },
            );
            if (want_nostr) {
                carl.seeding.publish(ctx, allocator, mi, carl.metainfo.infoHash(mi.raw_info), .{
                    .onion = .{ .host = hidden.?.onion_host, .port = hidden.?.onion_port },
                }, description, nostr_proxy) catch |err| {
                    log.warn("nostr publish failed: {} (continuing seed)", .{err});
                };
            }
        } else if (i2p_seed) {
            // Port 0 = the destination's default I2CP port; the STREAM FORWARD
            // delivers every inbound stream for the session regardless.
            if (want_nostr) {
                carl.seeding.publish(ctx, allocator, mi, carl.metainfo.infoHash(mi.raw_info), .{
                    .i2p = .{ .host = &i2p_host_buf, .port = 0 },
                }, description, null) catch |err| {
                    log.warn("nostr publish failed: {} (continuing seed)", .{err});
                };
            }
        } else {
            const ip = parseIpv4(external_ip.?) orelse {
                log.err("invalid --external-ip: {s}", .{external_ip.?});
                std.process.exit(1);
            };
            if (!carl.peer_announce.isRoutable(ip)) {
                log.err(
                    "--external-ip {d}.{d}.{d}.{d} is not routable; refusing to publish peer-announce",
                    .{ ip[0], ip[1], ip[2], ip[3] },
                );
                std.process.exit(1);
            }
            carl.seeding.publish(ctx, allocator, mi, carl.metainfo.infoHash(mi.raw_info), .{
                .ipv4 = .{ .ip = ip, .port = port },
            }, description, null) catch |err| {
                log.warn("nostr publish failed: {} (continuing seed)", .{err});
            };
        }
    }

    const listen_bind: carl.session.ListenBind = if (hidden_seed) .loopback else .any;
    const i2p_ptr: ?*carl.i2p_sam.Session = if (i2p_session) |*s| s else null;
    var session = carl.session.Session.init(
        ctx.io,
        ctx,
        allocator,
        mi,
        data_dir,
        .seed,
        port,
        null,
        listen_bind,
        tor_seed,
        i2p_ptr,
        i2p_seed,
    ) catch |err| {
        log.err("failed to initialize session: {}", .{err});
        std.process.exit(1);
    };
    defer session.deinit();

    // I2P seed: register inbound forwarding now that the loopback listener is up.
    if (i2p_seed) {
        if (session.listener == null) {
            log.err("i2p seed: loopback listener failed to bind on port {d}; the address would be unreachable", .{port});
            std.process.exit(1);
        }
        i2p_session.?.forward(port) catch |err| {
            log.err("i2p seed: STREAM FORWARD failed: {}; the .b32.i2p would be unreachable", .{err});
            std.process.exit(1);
        };
        log.info("i2p seed: forwarding {s} -> 127.0.0.1:{d}", .{ &i2p_host_buf, port });
    }

    session.run() catch |err| {
        log.err("session failed: {}", .{err});
        std.process.exit(1);
    };
}

fn parseTorSocksProxy(url: []const u8) carl.proxy.Proxy {
    return carl.proxy.parseUrl(url) catch |err| {
        log.err("invalid --tor-socks URL '{s}': {}", .{ url, err });
        std.process.exit(1);
    };
}

// -------------------------------------------------------------------------
// `carl create` — build a .torrent from a file or directory
// -------------------------------------------------------------------------

fn cmdCreate(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    path: []const u8,
    extra: []const [:0]const u8,
) !void {
    // Collect repeated -t / --tracker flags (parseFlag only returns the first).
    var trackers: std.ArrayList([]const u8) = .empty;
    defer trackers.deinit(allocator);
    {
        var i: usize = 0;
        while (i + 1 < extra.len) : (i += 1) {
            if (std.mem.eql(u8, extra[i], "-t") or std.mem.eql(u8, extra[i], "--tracker")) {
                if (extra[i + 1].len > 0) try trackers.append(allocator, extra[i + 1]);
            }
        }
    }
    const comment = parseFlag(extra, "--comment");
    const piece_length: u32 = parseUnsignedFlag(extra, "--piece-length", carl.metainfo.default_piece_length);

    const res = carl.metainfo.buildTorrent(io, allocator, path, .{
        .piece_length = piece_length,
        .trackers = trackers.items,
        .comment = comment,
        .created_by = "carl",
        .creation_date = std.Io.Clock.real.now(io).toSeconds(),
    }) catch |err| {
        log.err("could not create torrent from '{s}': {}", .{ path, err });
        std.process.exit(1);
    };
    defer allocator.free(res.data);

    // Default output: <basename>.torrent in the current directory.
    const base = std.fs.path.basename(path);
    const default_out = try std.fmt.allocPrint(allocator, "{s}.torrent", .{base});
    defer allocator.free(default_out);
    const out_path = parseFlag(extra, "-o") orelse parseFlag(extra, "--output") orelse default_out;

    {
        const f = std.Io.Dir.cwd().createFile(
            io,
            out_path,
            .{ .truncate = true },
        ) catch |err| {
            log.err("could not write '{s}': {}", .{ out_path, err });
            std.process.exit(1);
        };

        defer f.close(io);

        f.writeStreamingAll(io, res.data) catch |err| {
            log.err("could not write '{s}': {}", .{ out_path, err });
            std.process.exit(1);
        };
    }

    try stdout.print("created:      {s}\n", .{out_path});
    try stdout.print("name:         {s}\n", .{base});
    try stdout.print("files:        {d}\n", .{res.file_count});
    try stdout.print("size:         {d} bytes\n", .{res.total_length});
    try stdout.print("piece length: {d}\n", .{piece_length});
    if (trackers.items.len > 0) {
        try stdout.print("trackers:     {d}\n", .{trackers.items.len});
    } else {
        try stdout.print("trackers:     none (Nostr/DHT discovery)\n", .{});
    }
    try stdout.print("info hash:    ", .{});
    for (res.info_hash) |byte| try stdout.print("{x:0>2}", .{byte});
    try stdout.print("\n", .{});
}

// -------------------------------------------------------------------------
// `carl search`
// -------------------------------------------------------------------------

fn cmdSearch(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
    query: []const u8,
    limit: u32,
    single_relay: ?[]const u8,
    proxy: ?carl.proxy.Proxy,
) !void {
    var relay_urls: [][]const u8 = undefined;
    var relays_owned = false;
    if (single_relay) |r| {
        // Onion-only build: an explicit --relay must still be an onion URL.
        if (!carl.nostr_config.isOnionRelayUrl(r)) {
            log.err("--relay '{s}' rejected: onion-only build requires ws://<v3>.onion relay URLs", .{r});
            std.process.exit(1);
        }
        const arr = try allocator.alloc([]const u8, 1);
        arr[0] = r;
        relay_urls = arr;
    } else {
        // Relay resolution chain: explicit relays config file first, then the
        // active onion bootstrap record (imported store, else the bundled
        // pinned root). No clearnet fallback exists anywhere in the chain.
        relay_urls = carl.bootstrap.relayUrls(ctx, allocator) catch |err| {
            log.err("could not resolve onion relays (config + bootstrap record): {}", .{err});
            std.process.exit(1);
        };
        relays_owned = true;
    }
    defer {
        if (relays_owned) {
            carl.nostr_config.freeRelays(allocator, relay_urls);
        } else {
            allocator.free(relay_urls);
        }
    }

    log.info("searching {d} relays for '{s}' (limit {d})", .{ relay_urls.len, query, limit });

    // Many relays reject NIP-50 `search` with CLOSED rather than ignoring
    // it. Subscribe to recent kind-2003 events and match client-side instead.
    const filter: carl.nostr.Filter = .{
        .kinds = &[_]u32{carl.nip35.kind_torrent},
        .limit = @max(limit, 100),
    };

    var seen = std.StringHashMap(void).init(allocator);
    defer {
        var it = seen.iterator();
        while (it.next()) |e| allocator.free(e.key_ptr.*);
        seen.deinit();
    }

    // `--limit n` is the global cap on printed results across ALL relays, not
    // a per-relay multiplier. With 3 default relays this prevents `--limit 10`
    // from printing up to 30 unique results.
    var printed: u32 = 0;
    var found_any = false;
    // One-shot user search: honor the skip list unless it would silence every
    // relay (same gate as the daemon-side one-shots).
    const gate = carl.relay.oneShotGate(
        ctx.io,
        relay_urls,
        proxy,
    );
    relay_loop: for (relay_urls) |url| {
        if (printed >= limit) break;

        var r = carl.relay.dial(
            ctx.io,
            allocator,
            url,
            proxy,
            gate,
        ) catch |err| {
            log.warn("relay {s}: {}", .{ url, err });
            continue;
        };
        defer r.deinit();

        const events = carl.relay.subscribeAndCollect(allocator, &r, filter, .{
            .timeout_ms = 15_000,
            .max_events = @as(usize, @intCast(limit)) * 4,
            .verify_signatures = true,
        }) catch |err| {
            log.warn("relay {s} search failed: {}", .{ url, err });
            continue;
        };
        defer {
            for (events) |e| e.deinit(allocator);
            allocator.free(events);
        }

        for (events) |ev| {
            // Dedupe by event id.
            var id_hex_buf: [carl.nostr.event_id_len * 2]u8 = undefined;
            carl.secp.toHex(&ev.id, &id_hex_buf);
            const id_hex_owned = try allocator.dupe(u8, &id_hex_buf);
            const gop = seen.getOrPut(id_hex_owned) catch {
                allocator.free(id_hex_owned);
                continue;
            };
            if (gop.found_existing) {
                allocator.free(id_hex_owned);
                continue;
            }

            const entry = carl.nip35.parseEvent(allocator, ev) catch continue;
            defer entry.deinit(allocator);

            if (!textMatches(entry.title, query) and !textMatches(entry.description, query)) continue;

            found_any = true;
            try printSearchResult(stdout, entry);
            printed += 1;
            if (printed >= limit) break :relay_loop;
        }
    }

    if (!found_any) {
        try stdout.print("no results\n", .{});
    }
}

fn textMatches(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    // Case-insensitive ASCII substring search.
    if (haystack.len < needle.len) return false;
    const max_off = haystack.len - needle.len + 1;
    var off: usize = 0;
    while (off < max_off) : (off += 1) {
        var match = true;
        for (needle, 0..) |n, i| {
            const h = std.ascii.toLower(haystack[off + i]);
            const l = std.ascii.toLower(n);
            if (h != l) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

fn printSearchResult(stdout: anytype, entry: carl.nip35.TorrentEntry) !void {
    var ih_hex: [40]u8 = undefined;
    carl.secp.toHex(&entry.info_hash, &ih_hex);

    var total: u64 = 0;
    for (entry.files) |f| total += f.size;

    try stdout.print("─" ** 60 ++ "\n", .{});
    try stdout.print("title:     {s}\n", .{entry.title});
    try stdout.print("infohash:  {s}\n", .{ih_hex});
    try stdout.print("files:     {d}, total {d} bytes\n", .{ entry.files.len, total });
    try stdout.print("trackers:  {d}\n", .{entry.trackers.len});
    if (entry.description.len > 0) {
        try stdout.print("desc:      {s}\n", .{entry.description});
    }
    try stdout.print("magnet:    magnet:?xt=urn:btih:{s}\n", .{ih_hex});
}

// -------------------------------------------------------------------------
// `carl follow` — mirror everything a Nostr pubkey publishes
// -------------------------------------------------------------------------

fn cmdFollow(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    pubkey_arg: []const u8,
    extra: []const [:0]const u8,
) !void {
    const pubkey = carl.follow.parsePubkeyArg(pubkey_arg) catch {
        log.err("invalid pubkey '{s}' (expected npub1... or 64-char hex)", .{pubkey_arg});
        std.process.exit(1);
    };

    const route_str = parseFlag(extra, "--route") orelse "direct";
    const route = carl.api.Route.parse(route_str) orelse {
        log.err("invalid --route '{s}' (expected direct|i2p)", .{route_str});
        std.process.exit(1);
    };
    if (route != .direct and route != .i2p) {
        log.err("carl follow supports --route direct|i2p (tor/proxy mirrors are a follow-up)", .{});
        std.process.exit(1);
    }

    var external_ip: ?[4]u8 = null;
    if (parseFlag(extra, "--external-ip")) |s| {
        external_ip = parseIpv4(s) orelse {
            log.err("invalid --external-ip: {s}", .{s});
            std.process.exit(1);
        };
        if (!carl.peer_announce.isRoutable(external_ip.?)) {
            log.err("--external-ip {s} is not routable; refusing to publish peer-announces", .{s});
            std.process.exit(1);
        }
    }

    // Default mirror dir: <workdir>/follow-<pubkey prefix>, so different
    // followed publishers never mix data and the workdir stays reseedable.
    var dir_owned: ?[]u8 = null;
    defer if (dir_owned) |d| allocator.free(d);
    const dir = parseFlag(extra, "--dir") orelse blk: {
        var pk_hex: [64]u8 = undefined;
        carl.secp.toHex(&pubkey, &pk_hex);
        const base = try carl.workdir.ensure(ctx, allocator, null);
        defer allocator.free(base);
        dir_owned = try std.fmt.allocPrint(allocator, "{s}/follow-{s}", .{ base, pk_hex[0..12] });
        break :blk @as([]const u8, dir_owned.?);
    };

    try carl.follow.run(ctx, allocator, .{
        .pubkey = pubkey,
        .route = route,
        .dir = dir,
        .i2p_sam = parseFlag(extra, "--i2p-sam") orelse "127.0.0.1:7656",
        .external_ip = external_ip,
        .poll_interval_s = parseUnsignedFlag(extra, "--interval", 60),
    });
}

// -------------------------------------------------------------------------
// `carl drive` — shared folders over Nostr (kind-30035 drive index)
// -------------------------------------------------------------------------

fn parseDriveRoute(extra: []const [:0]const u8) carl.api.Route {
    const route_str = parseFlag(extra, "--route") orelse "direct";
    const route = carl.api.Route.parse(route_str) orelse {
        log.err("invalid --route '{s}' (expected direct|i2p)", .{route_str});
        std.process.exit(1);
    };
    if (route != .direct and route != .i2p) {
        log.err("carl drive supports --route direct|i2p (tor/proxy drives are a follow-up)", .{});
        std.process.exit(1);
    }
    return route;
}

fn cmdDrive(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    rest: []const [:0]const u8,
) !void {
    if (rest.len < 1) {
        log.err("usage: carl drive <create|subscribe> ...", .{});
        std.process.exit(1);
    }
    const sub = rest[0];
    if (std.mem.eql(u8, sub, "create")) {
        if (rest.len < 2) {
            log.err("usage: carl drive create <dir> --name <drive> [--route direct|i2p] [--external-ip ip] [--interval secs]", .{});
            std.process.exit(1);
        }
        const dir = rest[1];
        const extra = rest[2..];
        const name = parseFlag(extra, "--name") orelse {
            log.err("carl drive create requires --name <drive>", .{});
            std.process.exit(1);
        };
        // Same plumbing as `carl follow`: a direct-route publisher needs a
        // routable IPv4 to publish dialable kind-30078 announces.
        var external_ip: ?[4]u8 = null;
        if (parseFlag(extra, "--external-ip")) |s| {
            external_ip = parseIpv4(s) orelse {
                log.err("invalid --external-ip: {s}", .{s});
                std.process.exit(1);
            };
            if (!carl.peer_announce.isRoutable(external_ip.?)) {
                log.err("--external-ip {s} is not routable; refusing to publish peer-announces", .{s});
                std.process.exit(1);
            }
        }
        // The publisher watches a real folder; a typo must fail loudly.
        var d = std.Io.Dir.cwd().openDir(
            ctx.io,
            dir,
            .{},
        ) catch {
            log.err("cannot open drive dir '{s}'", .{dir});
            std.process.exit(1);
        };
        d.close(ctx.io);
        carl.drive.run(ctx, allocator, .{
            .role = .publisher,
            .dir = dir,
            .drive = name,
            .route = parseDriveRoute(extra),
            .external_ip = external_ip,
            .poll_interval_s = parseUnsignedFlag(extra, "--interval", 5),
        }) catch |err| {
            log.err("drive failed: {}", .{err});
            std.process.exit(1);
        };
    } else if (std.mem.eql(u8, sub, "subscribe")) {
        if (rest.len < 3) {
            log.err("usage: carl drive subscribe <npub|pubkey-hex> <drive-name> [--also <npub>]... [--dir d] [--route direct|i2p] [--interval secs]", .{});
            std.process.exit(1);
        }
        const author = carl.follow.parsePubkeyArg(rest[1]) catch {
            log.err("invalid pubkey '{s}' (expected npub1... or 64-char hex)", .{rest[1]});
            std.process.exit(1);
        };
        const name = rest[2];
        const extra = rest[3..];

        // Collect repeated --also flags (parseFlag only returns the first).
        var also: std.ArrayList([32]u8) = .empty;
        defer also.deinit(allocator);
        {
            var i: usize = 0;
            while (i < extra.len) : (i += 1) {
                if (std.mem.eql(u8, extra[i], "--also")) {
                    if (i + 1 >= extra.len) {
                        log.err("--also requires a pubkey argument", .{});
                        std.process.exit(1);
                    }
                    const pk = carl.follow.parsePubkeyArg(extra[i + 1]) catch {
                        log.err("invalid --also pubkey '{s}'", .{extra[i + 1]});
                        std.process.exit(1);
                    };
                    try also.append(allocator, pk);
                    i += 1; // consume the value
                }
            }
        }

        // Default sync dir: <workdir>/drive-<pubkey prefix>-<name>, so
        // different drives never mix data and the workdir stays reseedable.
        var dir_owned: ?[]u8 = null;
        defer if (dir_owned) |dd| allocator.free(dd);
        const dir = parseFlag(extra, "--dir") orelse blk: {
            var pk_hex: [64]u8 = undefined;
            carl.secp.toHex(&author, &pk_hex);
            const base = try carl.workdir.ensure(ctx, allocator, null);
            defer allocator.free(base);
            dir_owned = try std.fmt.allocPrint(allocator, "{s}/drive-{s}-{s}", .{ base, pk_hex[0..12], name });
            break :blk @as([]const u8, dir_owned.?);
        };

        carl.drive.run(ctx, allocator, .{
            .role = .subscriber,
            .dir = dir,
            .drive = name,
            .author = author,
            .also = also.items,
            .route = parseDriveRoute(extra),
            .relay_interval_s = parseUnsignedFlag(extra, "--interval", 15),
        }) catch |err| {
            log.err("drive failed: {}", .{err});
            std.process.exit(1);
        };
    } else {
        log.err("unknown drive subcommand: {s} (expected create|subscribe)", .{sub});
        std.process.exit(1);
    }
}

// -------------------------------------------------------------------------
// `carl nostr-keygen`
// -------------------------------------------------------------------------

fn cmdNostrKeygen(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
) !void {
    const sk = carl.secp.generateSecretKey() catch {
        log.err("failed to generate secret key", .{});
        std.process.exit(1);
    };
    const pk = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("failed to derive public key", .{});
        std.process.exit(1);
    };

    const nsec = carl.nostr_config.writeSecretKey(ctx, allocator, sk) catch |err| {
        log.err("failed to save key: {}", .{err});
        std.process.exit(1);
    };
    defer allocator.free(nsec);

    const npub = try carl.nip19.encode32(allocator, .npub, pk);
    defer allocator.free(npub);

    try stdout.print("wrote nsec (secret key) to your config dir\n", .{});
    try stdout.print("npub: {s}\n", .{npub});
    try stdout.print("\nkeep your nsec private. anyone with it can publish as you.\n", .{});
}

// -------------------------------------------------------------------------
// `carl whoami` — print the configured identity's npub
// -------------------------------------------------------------------------

fn cmdWhoami(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
) !void {
    const sk = carl.nostr_config.readSecretKey(ctx, allocator) catch {
        log.err("no nostr identity configured; run `carl nostr-keygen` first", .{});
        std.process.exit(1);
    };
    const pk = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("could not derive public key", .{});
        std.process.exit(1);
    };
    const npub = try carl.nip19.encode32(allocator, .npub, pk);
    defer allocator.free(npub);
    var pk_hex: [64]u8 = undefined;
    carl.secp.toHex(&pk, &pk_hex);
    try stdout.print("npub: {s}\nhex:  {s}\n", .{ npub, &pk_hex });
}

// -------------------------------------------------------------------------
// `carl daemon` — localhost HTTP+WebSocket API for the desktop GUI
// -------------------------------------------------------------------------

/// SIGINT handler for the daemon. Reuses the session shutdown flag so any
/// running transfer threads stop too; the blocking accept() returns EINTR and
/// the serve loop then exits.
fn daemonSigintHandler(
    _: @TypeOf(std.posix.SIG.INT),
) callconv(.c) void {
    carl.session.shutdown_requested.store(true, .release);
}

/// Watch the spawning parent (the desktop shell). If it dies — including a hard
/// SIGKILL/crash that bypasses the shell's own cleanup — request shutdown so we
/// never linger as an orphan holding the port. `kill(pid, 0)` probes existence:
/// ProcessNotFound means the parent is gone; PermissionDenied means it's alive.
fn parentWatchdog(
    io: std.Io,
    parent_pid: std.posix.pid_t,
) void {
    while (!carl.session.shutdown_requested.load(.acquire)) {
        io.sleep(.fromSeconds(1), .awake) catch return;
        std.posix.kill(
            parent_pid,
            @as(std.posix.SIG, @enumFromInt(0)),
        ) catch |err| switch (err) {
            error.ProcessNotFound => {
                carl.session.shutdown_requested.store(true, .release);
                return;
            },
            else => {}, // alive (e.g. PermissionDenied) — keep watching
        };
    }
}

/// Replay persisted transfers off the serve path so a slow anonymized re-add
/// (i2p SAM session / Tor hidden service) can't delay the daemon's HTTP bind.
fn restoreInBackground(mgr: *carl.manager.Manager) void {
    mgr.restoreTransfers();
}

fn cmdDaemon(
    io: std.Io,
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra: []const [:0]const u8,
) !void {
    const port = parsePortFlag(extra, "--port", 8088);
    const bt_port = parsePortFlag(extra, "--bt-port", 6881);
    const route_flag = parseFlag(extra, "--route");
    const route_str = route_flag orelse "direct";
    const route = carl.api.Route.parse(route_str) orelse {
        log.err("invalid --route '{s}' (expected direct|proxy|tor|i2p)", .{route_str});
        std.process.exit(1);
    };
    const socks = parseFlag(extra, "--socks") orelse "";
    const i2p_sam = parseFlag(extra, "--i2p-sam") orelse "";
    // Default to the unified carl work dir (CARL_DIR > persisted Settings
    // value > ~/Downloads/carl) so the daemon/GUI and the CLI share one
    // download + seed directory. An explicit flag or $CARL_DIR outranks the
    // persisted setting, and `download_dir_pinned` tells the manager so its
    // restore() doesn't clobber the dir with the stale DB value.
    const download_dir_flag = parseFlag(extra, "--download-dir");
    var download_dir_pinned = download_dir_flag != null;
    var download_dir_owned: ?[]u8 = null;
    defer if (download_dir_owned) |d| allocator.free(d);
    const download_dir = download_dir_flag orelse blk: {
        if (try carl.workdir.envOverride(allocator, null)) |d| {
            download_dir_owned = d;
            download_dir_pinned = true;
            break :blk @as([]const u8, d);
        }
        download_dir_owned = try carl.workdir.resolve(
            ctx,
            allocator,
            null,
        );
        break :blk @as([]const u8, download_dir_owned.?);
    };
    // Tor ControlPort config for reachable `.tor` seeds (hidden services). The
    // empty defaults let Manager.init fall back to 127.0.0.1:9051 + the default
    // cookie path, matching the CLI `carl seed --tor-seed` defaults.
    const tor_control = parseFlag(extra, "--tor-control") orelse "";
    const tor_cookie = parseFlag(extra, "--tor-cookie") orelse "";
    const tor_onion_port: u16 = parsePortFlag(extra, "--tor-onion-port", 80);

    // Token: use --token if given, else generate a random 32-hex secret. The
    // Tauri sidecar reads it off stdout and presents it on every request.
    var token_buf: [32]u8 = undefined;
    const token: []const u8 = if (parseFlag(extra, "--token")) |t| t else blk: {
        var raw: [16]u8 = undefined;
        io.random(&raw);
        const hex = "0123456789abcdef";
        for (raw, 0..) |b, i| {
            token_buf[i * 2] = hex[b >> 4];
            token_buf[i * 2 + 1] = hex[b & 0x0f];
        }
        break :blk token_buf[0..];
    };

    var mgr = carl.manager.Manager.init(io, ctx, allocator, .{
        .route = route,
        .route_explicit = route_flag != null,
        .socks = socks,
        .i2p_sam = i2p_sam,
        .download_dir = download_dir,
        .download_dir_pinned = download_dir_pinned,
        .listen_port = bt_port,
        .tor_control = tor_control,
        .tor_cookie = tor_cookie,
        .tor_onion_port = tor_onion_port,
    }) catch |err| {
        log.err("failed to init manager: {}", .{err});
        std.process.exit(1);
    };
    defer mgr.deinit();

    var daemon = carl.daemon.Daemon{ .allocator = allocator, .manager = &mgr, .token = token };

    const act = std.posix.Sigaction{
        .handler = .{ .handler = daemonSigintHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.INT, &act, null);

    // Optional parent-death watchdog: the desktop shell passes --parent-pid so a
    // hard-killed app doesn't leave the daemon orphaned on the port.
    if (parseFlag(extra, "--parent-pid")) |pid_str| {
        if (std.fmt.parseInt(std.posix.pid_t, pid_str, 10)) |pid| {
            if (std.Thread.spawn(.{}, parentWatchdog, .{ io, pid })) |t| {
                t.detach();
            } else |e| log.warn("parent watchdog failed to start: {}", .{e});
        } else |_| log.warn("invalid --parent-pid '{s}', ignoring", .{pid_str});
    }

    // Restore persisted transfers/seeds + settings in the BACKGROUND so the
    // daemon binds and answers the GUI immediately. Re-adding an anonymized
    // transfer does a slow blocking setup (an i2p SAM SESSION CREATE, a Tor
    // hidden service) — doing that inline froze startup for minutes with the
    // HTTP port unbound, so the app looked empty/stateless on restart. Now the
    // transfers re-appear in the UI as they come back. restore() is mutex-safe
    // against the concurrently-serving handlers (it goes through the same
    // add/persist locks). settings (route/download dir) are applied up front by
    // restoreSettings so the very first snapshot already reflects them.
    mgr.restoreSettings();
    if (std.Thread.spawn(.{}, restoreInBackground, .{&mgr})) |t| {
        t.detach();
    } else |e| {
        log.warn("restore thread failed to start ({}); restoring inline", .{e});
        mgr.restore();
    }

    // The token line is machine-readable (the GUI parses it); keep the format
    // stable: "token: <hex>".
    try stdout.print("carl daemon\n", .{});
    try stdout.print("listen: http://127.0.0.1:{d}\n", .{port});
    try stdout.print("token: {s}\n", .{token});
    try stdout.print("route: {s}\n", .{route_str});
    // 0.16 stdout is buffered (4 KiB). The GUI sidecar parses `token:` and
    // gives up after 10s if it never arrives — flush before serve() blocks.
    try stdout.flush();

    // On a proxy/tor route, check the SOCKS proxy up front and say clearly why
    // it's unreachable (the daemon keeps running and the GUI shows live health).
    // The i2p route doesn't use SOCKS (SAM bridge) — probing it here would warn
    // about Tor on a route that doesn't need it.
    if (route.usesSocks()) {
        // Mask any user:pass@ credentials before logging the proxy URL. redactUrl
        // is credential-safe even if this buffer is too small (it then returns
        // the bare host:port), so a fixed buffer can't leak the password.
        var rbuf: [512]u8 = undefined;
        const safe_socks = carl.proxy.redactUrl(socks, &rbuf);
        if (carl.proxy.parseUrl(socks)) |px| {
            const probe = carl.proxy.classifySocks5(io, allocator, px, 5);
            switch (probe.state) {
                .ok => log.info("SOCKS proxy {s} reachable", .{safe_socks}),
                .not_running => log.warn("SOCKS proxy {s} unreachable (connection refused) -- is Tor/your proxy running?", .{safe_socks}),
                .timeout => log.warn("SOCKS proxy {s} timed out -- check the address/port and that the proxy is up", .{safe_socks}),
                .rejected => log.warn("SOCKS proxy {s} rejected the SOCKS5 handshake -- check it's a SOCKS5 proxy (auth may be required)", .{safe_socks}),
            }
        } else |_| {
            log.warn("invalid --socks URL '{s}' for the {s} route", .{ safe_socks, route_str });
        }
    }

    daemon.serve(port) catch |err| {
        log.err("daemon error: {}", .{err});
        std.process.exit(1);
    };

    // Connection/WebSocket threads and the relay prober are detached; give them
    // a brief window to observe the shutdown flag and finish touching the
    // allocator before `daemon.deinit()`, `mgr.deinit()`, and the GPA teardown
    // run. (A full join of background threads is a follow-up; see
    // docs/daemon-api.md.)
    io.sleep(.fromMilliseconds(400), .awake) catch {};
    daemon.deinit();
}

// -------------------------------------------------------------------------
// Nostr helpers for seed/download
// -------------------------------------------------------------------------

/// Fetch the most recent kind-2003 (NIP-35) torrent event for `info_hash`,
/// returning its parsed entry (title, trackers, files). Caller owns the result
/// and must `deinit` it. Returns null if no matching event is found.
fn fetchNip35Entry(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    info_hash: [20]u8,
    proxy: ?carl.proxy.Proxy,
) ?carl.nip35.TorrentEntry {
    var ih_hex: [40]u8 = undefined;
    carl.secp.toHex(&info_hash, &ih_hex);

    var values_arr = [_][]const u8{&ih_hex};
    var tag_filters = [_]carl.nostr.Filter.TagFilter{.{ .letter = 'x', .values = &values_arr }};
    const filter: carl.nostr.Filter = .{
        .kinds = &[_]u32{carl.nip35.kind_torrent},
        .tags = &tag_filters,
        .limit = 20,
    };

    const relay_urls = carl.bootstrap.relayUrls(ctx, allocator) catch return null;
    defer carl.nostr_config.freeRelays(allocator, relay_urls);

    var best: ?carl.nip35.TorrentEntry = null;
    var best_created: i64 = std.math.minInt(i64);

    // One-shot metadata enrichment during a download: oneShotGate.
    const gate = carl.relay.oneShotGate(
        ctx.io,
        relay_urls,
        proxy,
    );
    for (relay_urls) |url| {
        var r = carl.relay.dial(
            ctx.io,
            allocator,
            url,
            proxy,
            gate,
        ) catch continue;
        defer r.deinit();
        const events = carl.relay.subscribeAndCollect(allocator, &r, filter, .{
            .timeout_ms = 10_000,
            .max_events = 20,
            .verify_signatures = true,
        }) catch continue;
        defer {
            for (events) |e| e.deinit(allocator);
            allocator.free(events);
        }
        for (events) |ev| {
            const entry = carl.nip35.parseEvent(allocator, ev) catch continue;
            if (!std.mem.eql(u8, &entry.info_hash, &info_hash)) {
                entry.deinit(allocator);
                continue;
            }
            if (entry.created_at > best_created) {
                if (best) |b| b.deinit(allocator);
                best_created = entry.created_at;
                best = entry;
            } else {
                entry.deinit(allocator);
            }
        }
    }
    return best;
}

/// `Session.PeerDiscovery` callback: re-run Nostr discovery when the download
/// has zero peers. The session carries everything we need (allocator +
/// info_hash), so the loop can keep retrying without extra state.
const CliPeerDiscoveryCtx = struct {
    session: *carl.session.Session,
    nostr_ctx: carl.nostr_config.Context,
    peers: []const []const u8 = &.{},
    want_nostr: bool = false,
};
/// Tor-down fail-closed policy helpers (pure, unit-tested):
/// - startup: a SOCKS endpoint that refuses connections OR does not answer
///   within the probe window means Tor is down → the CLI download exits with
///   a structured error instead of running a session that can never reach a
///   peer (no silent clearnet fallback). WSL2 mirrored networking does not
///   deliver RST on dead loopback ports (connect hangs → .timeout), so a
///   timeout counts as dead too; a healthy local Tor accepts the SOCKS
///   greeting in <1ms, making a 5s silence unambiguous.
/// - mid-run: with a proxy configured, onion/nostr discovery configured, and
///   the peer set still empty after a rediscovery re-dial, a dead-route probe
///   (refused OR unresponsive) means Tor died mid-session → fail closed the
///   same way.
fn socksStartupFatal(state: carl.proxy.ProxyState) bool {
    return state == .not_running or state == .timeout;
}

fn torMidRunFailClosed(
    proxy_set: bool,
    discovery_configured: bool,
    peers_zero: bool,
    probe_route_dead: bool,
) bool {
    return proxy_set and discovery_configured and peers_zero and probe_route_dead;
}

test "tor-down fail-closed policy" {
    try std.testing.expect(socksStartupFatal(.not_running));
    // WSL2 mirrored loopback: dead port hangs instead of RST -> timeout is dead.
    try std.testing.expect(socksStartupFatal(.timeout));
    try std.testing.expect(!socksStartupFatal(.ok));
    try std.testing.expect(!socksStartupFatal(.rejected));

    // Trips only when ALL conditions hold.
    try std.testing.expect(torMidRunFailClosed(true, true, true, true));
    try std.testing.expect(!torMidRunFailClosed(false, true, true, true)); // no proxy route
    try std.testing.expect(!torMidRunFailClosed(true, false, true, true)); // IPv4-only discovery
    try std.testing.expect(!torMidRunFailClosed(true, true, false, true)); // peers present
    try std.testing.expect(!torMidRunFailClosed(true, true, true, false)); // Tor alive, peer down
}

fn cliRediscoverPeersCb(ctx: *anyopaque) void {
    const discovery_ctx: *CliPeerDiscoveryCtx =
        @ptrCast(@alignCast(ctx));

    // Re-dial explicit --peer handoffs whenever the peer list dropped to
    // zero (a Tor circuit to the hidden service may not exist yet on the
    // first dial; the handoff peer may also have restarted).
    dialCliPeers(discovery_ctx.session, discovery_ctx.peers);

    // Mid-run Tor-down guard: if the session still has zero peers after the
    // re-dial and onion (or nostr) discovery is configured, re-probe the SOCKS
    // route; a dead-route probe (refused or unresponsive) means Tor died
    // mid-session → fail closed with a structured error instead of retrying
    // forever against a dead route. IPv4-only sessions never trip this (no
    // onion discovery).
    if (discovery_ctx.session.proxy) |px| {
        var onion_configured = discovery_ctx.want_nostr;
        for (discovery_ctx.peers) |spec| {
            if (parsePeerEndpoint(spec)) |ep| {
                if (ep.onion) onion_configured = true;
            }
        }
        const peers_zero = discovery_ctx.session.peers.items.len == 0;
        const probe_route_dead = peers_zero and blk: {
            const st = carl.proxy.classifySocks5(
                discovery_ctx.session.io,
                discovery_ctx.session.allocator,
                px,
                5,
            ).state;
            // .not_running = refused; .timeout = hang/unresponsive (WSL2
            // mirrored loopback never delivers RST — see policy docs above).
            break :blk st == .not_running or st == .timeout;
        };
        if (torMidRunFailClosed(true, onion_configured, peers_zero, probe_route_dead)) {
            log.err(
                "tor/SOCKS proxy {s}:{d} became unreachable mid-run (refused or unresponsive) with zero peers -- failing closed (onion-only route, no clearnet fallback)",
                .{ px.host, px.port },
            );
            std.process.exit(1);
        }
    }

    if (!discovery_ctx.want_nostr) return;
    collectNostrPeers(
        discovery_ctx.nostr_ctx,
        discovery_ctx.session.allocator,
        discovery_ctx.session.info_hash,
        discovery_ctx.session,
    );
}

/// Split a `host:port` peer argument. Accepts IPv4 dotted quads and `.onion`
/// hostnames; anything else is rejected (the CLI never resolves names
/// locally — onion hosts are handed to the SOCKS proxy for remote lookup).
fn parsePeerEndpoint(spec: []const u8) ?struct { host: []const u8, port: u16, onion: bool } {
    const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return null;
    const host = spec[0..colon];
    if (host.len == 0) return null;
    const port = std.fmt.parseUnsigned(u16, spec[colon + 1 ..], 10) catch return null;
    const onion = std.mem.endsWith(u8, host, ".onion");
    if (!onion and parseIpv4(host) == null) return null;
    return .{ .host = host, .port = port, .onion = onion };
}

/// Dial every explicitly configured `--peer` handoff. IPv4 peers are dialed
/// directly; `.onion` peers go through the session proxy (SOCKS5 with remote
/// DNS). Failed dials are logged and skipped — the peer-discovery callback
/// retries them on its interval while the session has zero peers.
fn dialCliPeers(session: *carl.session.Session, peers: []const []const u8) void {
    for (peers) |spec| {
        const ep = parsePeerEndpoint(spec) orelse {
            log.err("--peer '{s}' is not a valid host:port (IPv4 or .onion)", .{spec});
            continue;
        };
        if (ep.onion) {
            if (session.proxy == null) {
                log.err("--peer '{s}' is an onion host; --proxy socks5h://... is required", .{spec});
                continue;
            }
            session.connectOnionPeer(ep.host, ep.port) catch |err| {
                log.err("--peer {s} dial failed: {}", .{ spec, err });
                continue;
            };
        } else {
            const ip = parseIpv4(ep.host).?; // validated by parsePeerEndpoint
            const addr: std.Io.net.IpAddress = .{
                .ip4 = .{ .bytes = ip, .port = ep.port },
            };
            session.connectDirectPeer(addr) catch |err| {
                log.err("--peer {s} dial failed: {}", .{ spec, err });
                continue;
            };
        }
        log.info("--peer {s} dialed", .{spec});
    }
}

test "parsePeerEndpoint: IPv4, onion, and rejects" {
    const ok4 = parsePeerEndpoint("127.0.0.1:6881").?;
    try std.testing.expectEqualStrings("127.0.0.1", ok4.host);
    try std.testing.expectEqual(@as(u16, 6881), ok4.port);
    try std.testing.expect(!ok4.onion);

    const onion = parsePeerEndpoint("ukmpbaihxyz.onion:80").?;
    try std.testing.expect(onion.onion);
    try std.testing.expectEqual(@as(u16, 80), onion.port);

    // Rejects: no port, bad port, non-IPv4 non-onion host, empty host.
    try std.testing.expect(parsePeerEndpoint("127.0.0.1") == null);
    try std.testing.expect(parsePeerEndpoint("127.0.0.1:99999") == null);
    try std.testing.expect(parsePeerEndpoint("example.com:80") == null);
    try std.testing.expect(parsePeerEndpoint(":80") == null);
}

fn collectNostrPeers(
    nostr_ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    info_hash: [20]u8,
    session: *carl.session.Session,
) void {
    var ih_hex: [40]u8 = undefined;
    carl.secp.toHex(&info_hash, &ih_hex);

    const relay_urls = carl.bootstrap.relayUrls(nostr_ctx, allocator) catch return;
    defer carl.nostr_config.freeRelays(allocator, relay_urls);

    var values_arr = [_][]const u8{&ih_hex};
    var tag_filters = [_]carl.nostr.Filter.TagFilter{.{ .letter = 'd', .values = &values_arr }};
    const filter: carl.nostr.Filter = .{
        .kinds = &[_]u32{carl.peer_announce.kind_peer_announce},
        .tags = &tag_filters,
        .limit = 200,
    };

    var added: usize = 0;
    for (relay_urls) |url| {
        // Bail promptly on shutdown: this also runs as the periodic re-discovery
        // callback inside the session loop, so a Ctrl-C mid-query must be honored
        // without waiting out every relay's timeout.
        if (!session.running) return;
        // Periodic re-discovery: honor the health gate so a down or unusable
        // relay isn't re-dialed on every round.
        var r = carl.relay.dial(
            session.io,
            allocator,
            url,
            session.proxy,
            .honor,
        ) catch |err| {
            log.debug("nostr peer-discover: {s}: {}", .{ url, err });
            continue;
        };
        defer r.deinit();
        const events = carl.relay.subscribeAndCollect(allocator, &r, filter, .{
            .timeout_ms = 10_000,
            .max_events = 200,
            .verify_signatures = true,
        }) catch continue;
        defer {
            for (events) |e| e.deinit(allocator);
            allocator.free(events);
        }
        for (events) |ev| {
            const ann = carl.peer_announce.parse(ev) catch continue;
            if (!std.mem.eql(u8, &ann.info_hash, &info_hash)) continue;
            if (added >= 50) break;
            switch (ann.endpoint) {
                .ipv4 => |ep| {
                    const addr: std.Io.net.IpAddress = .{
                        .ip4 = .{
                            .bytes = ep.ip,
                            .port = ep.port,
                        },
                    };
                    session.connectDirectPeer(addr) catch continue;
                    added += 1;
                },
                .onion => |ep| {
                    if (session.proxy == null) {
                        log.warn(
                            "nostr peer {s}:{d} is a .onion host; use --proxy socks5h://127.0.0.1:9050 to connect",
                            .{ ep.host, ep.port },
                        );
                        continue;
                    }
                    session.connectOnionPeer(ep.host, ep.port) catch continue;
                    added += 1;
                },
                .i2p => |ep| {
                    // I2P peers need the daemon's `--route i2p` (a SAM session);
                    // the bare CLI download path has no I2P transport wired.
                    log.warn(
                        "nostr peer {s} is an I2P destination; run the daemon with --route i2p to connect",
                        .{ep.host},
                    );
                    continue;
                },
            }
        }
    }
    if (added > 0) log.info("added {d} peers from nostr", .{added});
}

fn parseIpv4(s: []const u8) ?[4]u8 {
    var result: [4]u8 = undefined;
    var octet: usize = 0;
    var start: usize = 0;
    for (s, 0..) |c, i| {
        if (c == '.') {
            if (octet >= 3) return null;
            const v = std.fmt.parseUnsigned(u8, s[start..i], 10) catch return null;
            result[octet] = v;
            octet += 1;
            start = i + 1;
        }
    }
    if (octet != 3) return null;
    const v = std.fmt.parseUnsigned(u8, s[start..], 10) catch return null;
    result[3] = v;
    return result;
}

// -------------------------------------------------------------------------
// `carl bootstrap-show` / `bootstrap-import` / `bootstrap-gen` — onion-only
// bootstrap record management (spec §2/§4): the bundled pinned root, signed
// rotation imports without an app update, and the operator tool that mints
// new records.
// -------------------------------------------------------------------------

fn keyHex(key: carl.secp.PublicKey, allocator: std.mem.Allocator) ![]u8 {
    var out: [64]u8 = undefined;
    carl.secp.toHex(&key, &out);
    return allocator.dupe(u8, &out);
}

/// Collect every occurrence of `flag` and its value (parseFlag only returns
/// the first). Caller owns the slice (values borrow extra_args).
/// Parse --sk: either a 64-char lowercase hex key or a path to a key file
/// (whose contents are trimmed and hex-decoded). Exits 1 on bad input.
fn parseMirrorSk(io: std.Io, allocator: std.mem.Allocator, s: []const u8) !carl.secp.SecretKey {
    var key: carl.secp.SecretKey = undefined;
    if (s.len == 64) {
        carl.secp.fromHex(s, &key) catch {
            log.err("mirror: --sk is not 64 lowercase hex chars", .{});
            std.process.exit(1);
        };
        return key;
    }
    const data = std.Io.Dir.cwd().readFileAlloc(io, s, allocator, .limited(4096)) catch |err| {
        log.err("mirror: cannot read --sk file '{s}': {}", .{ s, err });
        std.process.exit(1);
    };
    defer allocator.free(data);
    const trimmed = std.mem.trim(u8, data, " \r\n\t");
    if (trimmed.len != 64) {
        log.err("mirror: --sk file '{s}' does not hold a 64-char hex key", .{s});
        std.process.exit(1);
    }
    carl.secp.fromHex(trimmed, &key) catch {
        log.err("mirror: --sk file '{s}' is not lowercase hex", .{s});
        std.process.exit(1);
    };
    return key;
}

fn hexOut(key: *const [32]u8) [64]u8 {
    var out: [64]u8 = undefined;
    _ = carl.secp.toHex(key, &out);
    return out;
}

/// Hex-encode arbitrary-length bytes (e.g. 64-byte signatures). Caller owns.
fn hexOutN(bytes: []const u8, allocator: std.mem.Allocator) []u8 {
    const out = allocator.alloc(u8, bytes.len * 2) catch std.process.exit(1);
    _ = carl.secp.toHex(bytes, out);
    return out;
}

/// `carl mirror <init|publish|serve>` — the signed-mirror operator surface
/// (spec §2/§3): initialize a store from a manifest, publish new revisions,
/// and serve the store over loopback HTTP.
fn cmdMirror(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    if (extra_args.len == 0) {
        log.err("usage: carl mirror <init|publish|serve> ... (see --help)", .{});
        std.process.exit(1);
    }
    const sub = extra_args[0];
    const rest = extra_args[1..];

    if (std.mem.eql(u8, sub, "init")) {
        if (rest.len == 0) {
            log.err("usage: carl mirror init <manifest.btr> --store <dir> [--descriptor <path>]... [--discovery <path>]... --sk <file|64hex>", .{});
            std.process.exit(1);
        }
        const manifest_path = rest[0];
        const store_dir = parseFlag(rest, "--store") orelse {
            log.err("mirror init: --store <dir> is required", .{});
            std.process.exit(1);
        };
        const descriptors = try parseFlagAll(rest, "--descriptor", allocator);
        defer allocator.free(descriptors);
        const discovery = try parseFlagAll(rest, "--discovery", allocator);
        defer allocator.free(discovery);
        const sk_str = parseFlag(rest, "--sk") orelse {
            log.err("mirror init: --sk <file|64hex> is required", .{});
            std.process.exit(1);
        };
        const sk = try parseMirrorSk(io, allocator, sk_str);
        const res = try carl.mirror.initStore(io, allocator, .{
            .root = store_dir,
            .manifest_path = manifest_path,
            .sk = sk,
            .descriptor_paths = descriptors,
            .discovery_paths = discovery,
        });
        defer res.deinit(allocator);
        const signer_hex = hexOut(&res.signer);
        const digest_hex = hexOut(&res.release_digest);
        try stdout.print(
            "{{\"ok\":true,\"command\":\"mirror init\",\"store\":\"{s}\",\"signer\":\"{s}\",\"repo_id\":\"{s}\",\"upstream_revision\":\"{s}\",\"release_digest\":\"{s}\",\"descriptor_count\":{d},\"discovery_count\":{d}}}\n",
            .{ store_dir, &signer_hex, res.repo_id, res.upstream_revision, &digest_hex, res.descriptor_count, res.discovery_count },
        );
        try stdout.flush();
    } else if (std.mem.eql(u8, sub, "publish")) {
        if (rest.len == 0) {
            log.err("usage: carl mirror publish <manifest.btr> --store <dir> --sk <file|64hex>", .{});
            std.process.exit(1);
        }
        const manifest_path = rest[0];
        const store_dir = parseFlag(rest, "--store") orelse {
            log.err("mirror publish: --store <dir> is required", .{});
            std.process.exit(1);
        };
        const sk_str = parseFlag(rest, "--sk") orelse {
            log.err("mirror publish: --sk <file|64hex> is required", .{});
            std.process.exit(1);
        };
        const sk = try parseMirrorSk(io, allocator, sk_str);
        const res = try carl.mirror.publishManifest(io, allocator, store_dir, manifest_path, sk);
        defer allocator.free(res.repo_id);
        defer allocator.free(res.upstream_revision);
        const signer_hex = hexOut(&res.signer);
        const digest_hex = hexOut(&res.release_digest);
        try stdout.print(
            "{{\"ok\":true,\"command\":\"mirror publish\",\"store\":\"{s}\",\"signer\":\"{s}\",\"repo_id\":\"{s}\",\"upstream_revision\":\"{s}\",\"release_digest\":\"{s}\"}}\n",
            .{ store_dir, &signer_hex, res.repo_id, res.upstream_revision, &digest_hex },
        );
        try stdout.flush();
    } else if (std.mem.eql(u8, sub, "serve")) {
        const store_dir = parseFlag(rest, "--store") orelse {
            log.err("usage: carl mirror serve --store <dir> [--port p] [--onion <v3.onion>]", .{});
            std.process.exit(1);
        };
        const port = parsePortFlag(rest, "--port", 8317);
        const onion = parseFlag(rest, "--onion");
        const store = try carl.mirror.loadStore(io, allocator, store_dir);
        log.info("mirror: serving {s} on 127.0.0.1:{d} (signer {s})", .{
            store_dir,
            port,
            hexOut(&store.signer),
        });
        try carl.mirror.serve(.{
            .io = io,
            .allocator = allocator,
            .store = store,
            .port = port,
            .onion_host = onion,
        });
    } else {
        log.err("unknown mirror subcommand: {s} (want init|publish|serve)", .{sub});
        std.process.exit(1);
    }
}

fn parseFlagAll(
    extra_args: []const [:0]const u8,
    flag: []const u8,
    allocator: std.mem.Allocator,
) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer list.deinit(allocator);
    var i: usize = 0;
    while (i + 1 < extra_args.len) : (i += 1) {
        if (std.mem.eql(u8, extra_args[i], flag)) {
            try list.append(allocator, extra_args[i + 1]);
            i += 1; // skip the value so it can't be re-read as a flag
        }
    }
    return list.toOwnedSlice(allocator);
}

/// Write a secret key as 64 hex chars + newline, 0600.
fn writeSecretHexFile(io: std.Io, path: []const u8, sk: carl.secp.SecretKey) !void {
    var hex: [64]u8 = undefined;
    carl.secp.toHex(&sk, &hex);
    const perms: std.Io.File.Permissions = @enumFromInt(0o600);
    var file = try std.Io.Dir.cwd().createFile(io, path, .{
        .truncate = true,
        .permissions = perms,
    });
    defer file.close(io);
    try file.writeStreamingAll(io, &hex);
    try file.writeStreamingAll(io, "\n");
}

fn cmdBootstrapShow(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
) !void {
    const active = carl.bootstrap.loadActive(ctx, allocator) catch |err| {
        log.err("cannot load bootstrap record: {} (embedded root broken — rebuild carl)", .{err});
        std.process.exit(1);
    };
    defer active.record.deinit(allocator);
    const b = active.record;

    const signer_hex = try keyHex(b.signer, allocator);
    defer allocator.free(signer_hex);

    try stdout.print("source:       {s}\n", .{@tagName(active.source)});
    try stdout.print("version:      {d}\n", .{b.version});
    try stdout.print("published_at: {d}\n", .{b.published_at});
    try stdout.print("expires_at:   {d}\n", .{b.expires_at});
    try stdout.print("signer:       {s}\n", .{signer_hex});
    for (b.trust_keys) |tk| {
        const tk_hex = try keyHex(tk, allocator);
        defer allocator.free(tk_hex);
        try stdout.print("trust_key:    {s}\n", .{tk_hex});
    }
    const sig_ok = try carl.bootstrap.verifySignature(b, allocator);
    try stdout.print("signature:    {s}\n", .{if (sig_ok) "valid" else "INVALID"});
    try stdout.print("relays ({d}):\n", .{b.relays.len});
    for (b.relays) |r| {
        try stdout.print("  ws://{s}\n", .{r});
    }
}

fn cmdBootstrapImport(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
    path: []const u8,
) !void {
    const now: i64 = @intCast(std.Io.Clock.real.now(ctx.io).toSeconds());
    const imported = carl.bootstrap.importFile(ctx, allocator, path, now) catch |err| {
        const msg = switch (err) {
            error.UnknownSigner => "signer is not pinned by the active bootstrap record — refusing import",
            error.Expired => "record has expired (expires_at <= now)",
            error.Regression => "record is not newer than the active one (rollback protection) — refusing import",
            error.BadSignature => "signature does not verify",
            error.TooFewRelays => "record has fewer than 2 relays",
            error.InvalidRelay => "record contains a non-v3-onion relay endpoint",
            error.DuplicateRelay => "record contains duplicate relays",
            error.TooFewTrustKeys => "record pins no trust keys",
            error.ZeroTrustKey, error.ZeroSigner, error.ZeroSignature => "record contains a zero key/signature",
            error.UnsupportedVersion => "unsupported bootstrap version",
            error.InvalidTimeRange => "record's expires_at is not after published_at",
            error.BadDomainTag, error.BadStructure, error.BadKeyOrder, error.BadField => "record is not a valid carl bootstrap record",
            else => "import failed",
        };
        log.err("bootstrap import rejected ({s}): {s}", .{ @errorName(err), msg });
        std.process.exit(1);
    };
    defer imported.deinit(allocator);

    try stdout.print("imported bootstrap record from '{s}'\n", .{path});
    try stdout.print("published_at: {d}\n", .{imported.published_at});
    try stdout.print("expires_at:   {d}\n", .{imported.expires_at});
    try stdout.print("relays ({d}):\n", .{imported.relays.len});
    for (imported.relays) |r| {
        try stdout.print("  ws://{s}\n", .{r});
    }
    try stdout.print("new relays are active immediately (no app update needed)\n", .{});
}

fn cmdBootstrapGen(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    // ---- relays ----
    const relay_args = try parseFlagAll(extra_args, "--relay", allocator);
    defer allocator.free(relay_args);
    if (relay_args.len < carl.bootstrap.MIN_RELAYS) {
        log.err("bootstrap-gen: need at least {d} --relay <v3.onion> endpoints (have {d})", .{
            carl.bootstrap.MIN_RELAYS, relay_args.len,
        });
        std.process.exit(1);
    }
    for (relay_args) |r| {
        if (!carl.onion.isValidV3Endpoint(r)) {
            log.err("bootstrap-gen: '{s}' is not a valid v3 onion endpoint", .{r});
            std.process.exit(1);
        }
    }

    // ---- signer key ----
    var sk: carl.secp.SecretKey = undefined;
    if (parseFlag(extra_args, "--sk")) |sk_hex| {
        if (sk_hex.len != 64) {
            log.err("bootstrap-gen: --sk must be 64 hex chars", .{});
            std.process.exit(1);
        }
        carl.secp.fromHex(sk_hex, &sk) catch {
            log.err("bootstrap-gen: --sk is not valid hex", .{});
            std.process.exit(1);
        };
    } else if (parseFlag(extra_args, "--sk-out")) |sk_out| {
        sk = carl.secp.generateSecretKey() catch {
            log.err("bootstrap-gen: key generation failed", .{});
            std.process.exit(1);
        };
        try writeSecretHexFile(io, sk_out, sk);
        log.info("generated signer key; secret written to {s} (0600) — it signs future rotations, keep it safe", .{sk_out});
    } else {
        log.err("bootstrap-gen: need --sk <64-hex> or --sk-out <file>", .{});
        std.process.exit(1);
    }
    const signer = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("bootstrap-gen: invalid signer secret key", .{});
        std.process.exit(1);
    };

    // ---- trust keys ----
    var trust_pks: std.ArrayList(carl.secp.PublicKey) = .empty;
    defer trust_pks.deinit(allocator);
    const tk_args = try parseFlagAll(extra_args, "--trust-key", allocator);
    defer allocator.free(tk_args);
    for (tk_args) |h| {
        if (h.len != 64) {
            log.err("bootstrap-gen: --trust-key must be 64 hex chars", .{});
            std.process.exit(1);
        }
        var pk: carl.secp.PublicKey = undefined;
        carl.secp.fromHex(h, &pk) catch {
            log.err("bootstrap-gen: --trust-key '{s}' is not valid hex", .{h});
            std.process.exit(1);
        };
        try trust_pks.append(allocator, pk);
    }
    if (parseFlag(extra_args, "--trust-sk-out")) |tsk_out| {
        const tsk = carl.secp.generateSecretKey() catch {
            log.err("bootstrap-gen: trust key generation failed", .{});
            std.process.exit(1);
        };
        const tpk = carl.secp.publicKeyFromSecret(tsk) catch {
            log.err("bootstrap-gen: invalid generated trust key", .{});
            std.process.exit(1);
        };
        try writeSecretHexFile(io, tsk_out, tsk);
        try trust_pks.append(allocator, tpk);
        log.info("generated trust key; secret written to {s} (0600) — it can sign future rotations, keep it safe", .{tsk_out});
    }
    if (trust_pks.items.len == 0) {
        log.err("bootstrap-gen: need at least one --trust-key <hex> or --trust-sk-out <file>", .{});
        std.process.exit(1);
    }

    // ---- expiry + output ----
    const days = std.fmt.parseUnsigned(u32, parseFlag(extra_args, "--expires-in-days") orelse "365", 10) catch {
        log.err("bootstrap-gen: --expires-in-days must be a number", .{});
        std.process.exit(1);
    };
    const out_path = parseFlag(extra_args, "--out") orelse "bootstrap.btr";

    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    // parseFlagAll entries borrow argv — deep-copy so the record owns its
    // relay strings (Bootstrap.deinit frees them).
    const relay_slice = try allocator.dupe([]const u8, relay_args);
    errdefer allocator.free(relay_slice);
    for (relay_args, 0..) |r, i| {
        relay_slice[i] = try allocator.dupe(u8, r);
    }
    var b: carl.bootstrap.Bootstrap = .{
        .version = carl.bootstrap.BOOTSTRAP_VERSION,
        .published_at = now,
        .expires_at = now + @as(i64, @intCast(days)) * 86_400,
        .relays = relay_slice,
        .trust_keys = try trust_pks.toOwnedSlice(allocator),
        .signer = signer,
        .signature = [_]u8{0} ** 64,
    };
    defer b.deinit(allocator);

    b.signature = try carl.bootstrap.sign(b, allocator, sk);
    try carl.bootstrap.validate(b);
    const wire = try carl.bootstrap.encode(b, allocator);
    defer allocator.free(wire);

    var file = try std.Io.Dir.cwd().createFile(io, out_path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, wire);

    const signer_hex = try keyHex(signer, allocator);
    defer allocator.free(signer_hex);
    try stdout.print("wrote bootstrap record to {s} ({d} bytes)\n", .{ out_path, wire.len });
    try stdout.print("published_at: {d}\n", .{b.published_at});
    try stdout.print("expires_at:   {d}\n", .{b.expires_at});
    try stdout.print("signer:       {s}\n", .{signer_hex});
    for (b.trust_keys) |tk| {
        const tk_hex = try keyHex(tk, allocator);
        defer allocator.free(tk_hex);
        try stdout.print("trust_key:    {s}\n", .{tk_hex});
    }
    try stdout.print("relays ({d}):\n", .{b.relays.len});
    for (b.relays) |r| {
        try stdout.print("  ws://{s}\n", .{r});
    }
    try stdout.print("\nimport elsewhere with: carl bootstrap-import {s}\n", .{out_path});
}

// -------------------------------------------------------------------------
// `carl trust-show` / `trust-import` / `trust-gen` — operator trust registry
// (spec §3): pinned operator keys gating every canonical record signer,
// signed rotation with rollback protection, and permanent revocation.
// -------------------------------------------------------------------------

fn trustKeyLess(_: void, a: carl.trust.TrustKey, b: carl.trust.TrustKey) bool {
    return std.mem.order(u8, &a.key, &b.key) == .lt;
}

fn trustPkLess(_: void, a: carl.secp.PublicKey, b: carl.secp.PublicKey) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

fn mustParseHexPk(h: []const u8, what: []const u8) carl.secp.PublicKey {
    if (h.len != 64) {
        log.err("trust-gen: {s} must be 64 hex chars", .{what});
        std.process.exit(1);
    }
    var pk: carl.secp.PublicKey = undefined;
    carl.secp.fromHex(h, &pk) catch {
        log.err("trust-gen: {s} '{s}' is not valid hex", .{ what, h });
        std.process.exit(1);
    };
    return pk;
}

fn pkInList(list: []const carl.secp.PublicKey, pk: carl.secp.PublicKey) bool {
    for (list) |x| {
        if (std.mem.eql(u8, &x, &pk)) return true;
    }
    return false;
}

fn cmdTrustShow(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
) !void {
    const active = carl.trust.loadActive(ctx, allocator) catch |err| {
        log.err("cannot load trust record: {} (embedded root broken — rebuild carl)", .{err});
        std.process.exit(1);
    };
    defer active.record.deinit(allocator);
    const r = active.record;

    const now: i64 = @intCast(std.Io.Clock.real.now(ctx.io).toSeconds());
    const signer_hex = try keyHex(r.signer, allocator);
    defer allocator.free(signer_hex);

    try stdout.print("source:       {s}\n", .{@tagName(active.source)});
    try stdout.print("version:      {d}\n", .{r.version});
    try stdout.print("key_epoch:    {d}\n", .{r.key_epoch});
    try stdout.print("published_at: {d}\n", .{r.published_at});
    try stdout.print("expires_at:   {d} ({s})\n", .{ r.expires_at, if (r.expires_at > now) "valid" else "EXPIRED" });
    try stdout.print("signer:       {s}\n", .{signer_hex});
    for (r.trust_keys) |tk| {
        const tk_hex = try keyHex(tk.key, allocator);
        defer allocator.free(tk_hex);
        try stdout.print("trust_key:    {s} (added_at {d})\n", .{ tk_hex, tk.added_at });
    }
    for (r.revoked) |rk| {
        const rk_hex = try keyHex(rk, allocator);
        defer allocator.free(rk_hex);
        try stdout.print("revoked:      {s}\n", .{rk_hex});
    }
    const sig_ok = try carl.trust.verifySignature(r, allocator);
    try stdout.print("signature:    {s}\n", .{if (sig_ok) "valid" else "INVALID"});
}

fn cmdTrustImport(
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
    path: []const u8,
) !void {
    const now: i64 = @intCast(std.Io.Clock.real.now(ctx.io).toSeconds());
    const imported = carl.trust.importFile(ctx, allocator, path, now) catch |err| {
        const msg = switch (err) {
            error.UnknownSigner => "signer is not pinned by the active trust record — refusing import",
            error.RevokedKey => "a revoked key would be re-pinned, or the signer itself was revoked — revocation is permanent",
            error.Expired => "record has expired (expires_at <= now)",
            error.Regression => "record is not newer than the active one on BOTH key_epoch and published_at (rollback protection) — refusing import",
            error.BadSignature => "signature does not verify",
            error.TooFewTrustKeys => "record pins no trust keys",
            error.ZeroTrustKey, error.ZeroSigner, error.ZeroSignature => "record contains a zero key/signature",
            error.UnsupportedVersion => "unsupported trust-keys version",
            error.InvalidTimeRange => "record's expires_at is not after published_at",
            error.BadDomainTag, error.BadStructure, error.BadKeyOrder, error.BadField => "record is not a valid carl trust-keys record",
            error.OutOfMemory => "out of memory",
            else => "import failed",
        };
        log.err("trust import rejected ({s}): {s}", .{ @errorName(err), msg });
        std.process.exit(1);
    };
    defer imported.deinit(allocator);

    try stdout.print("imported trust record from '{s}'\n", .{path});
    try stdout.print("key_epoch:    {d}\n", .{imported.key_epoch});
    try stdout.print("published_at: {d}\n", .{imported.published_at});
    try stdout.print("expires_at:   {d}\n", .{imported.expires_at});
    const imported_signer = try keyHex(imported.signer, allocator);
    defer allocator.free(imported_signer);
    try stdout.print("signer:       {s}\n", .{imported_signer});
    for (imported.trust_keys) |tk| {
        const tk_hex = try keyHex(tk.key, allocator);
        defer allocator.free(tk_hex);
        try stdout.print("trust_key:    {s} (added_at {d})\n", .{ tk_hex, tk.added_at });
    }
    for (imported.revoked) |rk| {
        const rk_hex = try keyHex(rk, allocator);
        defer allocator.free(rk_hex);
        try stdout.print("revoked:      {s}\n", .{rk_hex});
    }
    try stdout.print("new trust set is active immediately (no app update needed)\n", .{});
}

fn cmdTrustGen(
    io: std.Io,
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    // ---- signer key (hex or key file; or generate + write 0600) ----
    var sk: carl.secp.SecretKey = undefined;
    if (parseFlag(extra_args, "--sk")) |s| {
        sk = try parseMirrorSk(io, allocator, s);
    } else if (parseFlag(extra_args, "--sk-out")) |sk_out| {
        sk = carl.secp.generateSecretKey() catch {
            log.err("trust-gen: key generation failed", .{});
            std.process.exit(1);
        };
        try writeSecretHexFile(io, sk_out, sk);
        log.info("trust-gen: generated signer key; secret written to {s} (0600) — it signs future rotations, keep it safe", .{sk_out});
    } else {
        log.err("trust-gen: need --sk <64-hex|file> or --sk-out <file>", .{});
        std.process.exit(1);
    }
    const signer = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("trust-gen: invalid signer secret key", .{});
        std.process.exit(1);
    };

    // ---- active record = carryover floor (lenient: a broken/absent root
    // just means minting at epoch 1 with no carryover) ----
    var epoch: u64 = 1;
    var carry_keys: std.ArrayList(carl.trust.TrustKey) = .empty;
    var carry_revoked: std.ArrayList(carl.secp.PublicKey) = .empty;
    if (carl.trust.loadActive(ctx, allocator)) |active| {
        epoch = active.record.key_epoch + 1;
        try carry_keys.appendSlice(allocator, active.record.trust_keys);
        try carry_revoked.appendSlice(allocator, active.record.revoked);
        active.record.deinit(allocator);
    } else |err| {
        log.warn("trust-gen: no usable active record ({s}); minting at epoch 1 with no carryover", .{@errorName(err)});
    }

    // ---- flags ----
    const add_args = try parseFlagAll(extra_args, "--add-key", allocator);
    defer allocator.free(add_args);
    const rev_args = try parseFlagAll(extra_args, "--revoke-key", allocator);
    defer allocator.free(rev_args);

    // Revoked set = carryover ∪ explicit, deduped + sorted (wire canonicality).
    var rev_list: std.ArrayList(carl.secp.PublicKey) = .empty;
    errdefer rev_list.deinit(allocator);
    try rev_list.appendSlice(allocator, carry_revoked.items);
    for (rev_args) |h| {
        const pk = mustParseHexPk(h, "--revoke-key");
        if (!pkInList(rev_list.items, pk)) try rev_list.append(allocator, pk);
    }
    std.sort.pdq(carl.secp.PublicKey, rev_list.items, {}, trustPkLess);

    // The signing key cannot revoke itself — its own record would be
    // rejected at import (signer ∈ previously_revoked). Fail fast instead.
    if (pkInList(rev_list.items, signer)) {
        log.err("trust-gen: the signing key cannot be revoked by its own record", .{});
        std.process.exit(1);
    }
    // A key both added and revoked in the same record is a contradiction.
    for (add_args) |h| {
        const pk = mustParseHexPk(h, "--add-key");
        if (pkInList(rev_list.items, pk)) {
            log.err("trust-gen: --add-key {s} is also revoked in the same record", .{h});
            std.process.exit(1);
        }
    }

    // Pinned set = carryover (minus revoked) ∪ signer ∪ adds; sorted, deduped.
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    var pin_list: std.ArrayList(carl.trust.TrustKey) = .empty;
    errdefer pin_list.deinit(allocator);
    for (carry_keys.items) |tk| {
        if (!pkInList(rev_list.items, tk.key)) try pin_list.append(allocator, tk);
    }
    // Signer auto-pinned: it signs the record, and trustedSignersOf would
    // include it anyway — pinning keeps the displayed set honest.
    var have_signer = false;
    for (pin_list.items) |tk| {
        if (std.mem.eql(u8, &tk.key, &signer)) have_signer = true;
    }
    if (!have_signer) try pin_list.append(allocator, .{ .key = signer, .added_at = now });
    for (add_args) |h| {
        const pk = mustParseHexPk(h, "--add-key");
        var dup = false;
        for (pin_list.items) |tk| {
            if (std.mem.eql(u8, &tk.key, &pk)) dup = true;
        }
        if (!dup) try pin_list.append(allocator, .{ .key = pk, .added_at = now });
    }
    std.sort.pdq(carl.trust.TrustKey, pin_list.items, {}, trustKeyLess);

    // ---- epoch / expiry / output ----
    if (parseFlag(extra_args, "--epoch")) |e| {
        epoch = std.fmt.parseUnsigned(u64, e, 10) catch {
            log.err("trust-gen: --epoch must be a number", .{});
            std.process.exit(1);
        };
    }
    const days = std.fmt.parseUnsigned(u32, parseFlag(extra_args, "--expires-in-days") orelse "365", 10) catch {
        log.err("trust-gen: --expires-in-days must be a number", .{});
        std.process.exit(1);
    };
    if (days < 1) {
        log.err("trust-gen: --expires-in-days must be >= 1", .{});
        std.process.exit(1);
    }
    const out_path = parseFlag(extra_args, "--out") orelse "trust.btr";

    var r: carl.trust.TrustRecord = .{
        .version = carl.trust.TRUST_VERSION,
        .key_epoch = epoch,
        .published_at = now,
        .expires_at = now + @as(i64, @intCast(days)) * 86_400,
        .trust_keys = try pin_list.toOwnedSlice(allocator),
        .revoked = try rev_list.toOwnedSlice(allocator),
        .signer = signer,
        .signature = [_]u8{0} ** 64,
    };
    defer r.deinit(allocator);
    r.signature = try carl.trust.sign(r, allocator, sk);
    try carl.trust.validate(r);
    const wire = try carl.trust.encode(r, allocator);
    defer allocator.free(wire);

    var file = try std.Io.Dir.cwd().createFile(io, out_path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, wire);

    const signer_hex = try keyHex(signer, allocator);
    defer allocator.free(signer_hex);
    try stdout.print("wrote trust record to {s} ({d} bytes)\n", .{ out_path, wire.len });
    try stdout.print("key_epoch:    {d}\n", .{r.key_epoch});
    try stdout.print("published_at: {d}\n", .{r.published_at});
    try stdout.print("expires_at:   {d}\n", .{r.expires_at});
    try stdout.print("signer:       {s}\n", .{signer_hex});
    for (r.trust_keys) |tk| {
        const tk_hex = try keyHex(tk.key, allocator);
        defer allocator.free(tk_hex);
        try stdout.print("trust_key:    {s} (added_at {d})\n", .{ tk_hex, tk.added_at });
    }
    for (r.revoked) |rk| {
        const rk_hex = try keyHex(rk, allocator);
        defer allocator.free(rk_hex);
        try stdout.print("revoked:      {s}\n", .{rk_hex});
    }
    try stdout.print("\nimport with: carl trust-import {s}\n", .{out_path});
}

fn parseFlag(extra_args: []const [:0]const u8, flag: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i + 1 < extra_args.len) : (i += 1) {
        if (std.mem.eql(u8, extra_args[i], flag)) {
            return extra_args[i + 1];
        }
    }
    return null;
}

fn parsePort(extra_args: []const [:0]const u8) u16 {
    const port_str = parseFlag(extra_args, "--port") orelse return 6881;
    return std.fmt.parseUnsigned(u16, port_str, 10) catch 6881;
}

fn parsePortFlag(extra_args: []const [:0]const u8, flag: []const u8, default: u16) u16 {
    const port_str = parseFlag(extra_args, flag) orelse return default;
    return std.fmt.parseUnsigned(u16, port_str, 10) catch default;
}

/// Parse `--proxy <url>`. Exits with an error if the URL is malformed or the
/// flag is given without a value, so a typo never silently falls back to a
/// direct (de-anonymized) connection.
fn parseProxy(extra_args: []const [:0]const u8) ?carl.proxy.Proxy {
    const url = parseFlag(extra_args, "--proxy") orelse {
        // `--proxy` as the last argument has no value, so parseFlag returns
        // null. Fail closed rather than running unproxied (which would leak
        // the real IP) -- distinguish "flag absent" from "flag without value".
        for (extra_args) |a| {
            if (std.mem.eql(u8, a, "--proxy")) {
                log.err("--proxy requires a URL value (e.g. socks5h://host:1080)", .{});
                std.process.exit(1);
            }
        }
        return null;
    };
    return carl.proxy.parseUrl(url) catch |err| {
        log.err("invalid --proxy URL '{s}': {}", .{ url, err });
        std.process.exit(1);
    };
}

fn parseFlagPresent(extra_args: []const [:0]const u8, flag: []const u8) bool {
    for (extra_args) |a| if (std.mem.eql(u8, a, flag)) return true;
    return false;
}

// ---------------------------------------------------------------------------
// HF catalog importer commands (spec §2/§3: the ONLY component allowed HF
// egress; runs standalone as an operator tool — clients never see clearnet).
// ---------------------------------------------------------------------------

const HfFlags = struct {
    repos: std.ArrayList([:0]const u8),
    store: ?[]const u8 = null,
    api_base: ?[]const u8 = null,
    revision: ?[]const u8 = null,
    token: ?[]const u8 = null,
    no_verify: bool = false,
};

fn parseHfFlags(allocator: std.mem.Allocator, args: []const [:0]const u8) !HfFlags {
    var f = HfFlags{ .repos = .empty };
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--store")) {
            i += 1;
            if (i >= args.len) {
                log.err("--store needs a value", .{});
                std.process.exit(1);
            }
            f.store = args[i];
        } else if (std.mem.eql(u8, a, "--api-base")) {
            i += 1;
            if (i >= args.len) {
                log.err("--api-base needs a value", .{});
                std.process.exit(1);
            }
            f.api_base = args[i];
        } else if (std.mem.eql(u8, a, "--revision")) {
            i += 1;
            if (i >= args.len) {
                log.err("--revision needs a value", .{});
                std.process.exit(1);
            }
            f.revision = args[i];
        } else if (std.mem.eql(u8, a, "--token")) {
            i += 1;
            if (i >= args.len) {
                log.err("--token needs a value", .{});
                std.process.exit(1);
            }
            f.token = args[i];
        } else if (std.mem.eql(u8, a, "--no-verify")) {
            f.no_verify = true;
        } else if (a.len > 0 and a[0] == '-') {
            log.err("unknown flag: {s}", .{a});
            std.process.exit(1);
        } else {
            try f.repos.append(allocator, a);
        }
    }
    return f;
}

fn defaultHfStore(allocator: std.mem.Allocator) ![]const u8 {
    // <cwd>/hf-catalog-store unless --store given; operator tool, explicit
    // location on disk is the point.
    return allocator.dupe(u8, "hf-catalog-store");
}

fn printSnapSummary(io: std.Io, stdout: anytype, snap: carl.hf_catalog.Snapshot, store: ?[]const u8) !void {
    try stdout.print(
        \\snapshot_time={d} complete={} note={s}
        \\requested={d} imported={d} missing={d} unknown={d}
        \\
    , .{
        snap.snapshot_time,
        snap.complete,
        if (snap.note.len > 0) snap.note else "-",
        snap.requested_repos.len,
        snap.imported,
        snap.missing.len,
        snap.unknown.len,
    });
    for (snap.missing) |m| {
        try stdout.print("  MISSING  {s}: {s}\n", .{ m.repo, m.reason });
    }
    for (snap.unknown) |u| {
        try stdout.print("  UNKNOWN  {s}: {s}\n", .{ u.repo, u.reason });
    }
    for (snap.repos) |r| {
        try stdout.print(
            "  REPO     {s} rev={s} status={s} license={s} card={} files={d} bytes={d}\n",
            .{ r.repo_id, r.revision, r.status, if (r.license.len > 0) r.license else "-", r.card_present, r.files.len, r.total_bytes },
        );
    }
    if (store) |s| try stdout.print("stored: {s}\n", .{s});
    _ = io;
}

fn cmdHfImport(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, args: []const [:0]const u8) !void {
    var f = try parseHfFlags(allocator, args);
    defer f.repos.deinit(allocator);
    if (f.repos.items.len == 0) {
        log.err("usage: carl hf-import <repo-id>... [--store dir] [--api-base url] [--revision ref] [--token t] [--no-verify]", .{});
        std.process.exit(1);
    }
    const store = f.store orelse try defaultHfStore(allocator);
    var repo_ids: std.ArrayList([]const u8) = .empty;
    defer repo_ids.deinit(allocator);
    for (f.repos.items) |r| try repo_ids.append(allocator, r);

    // Token never required for public repos; gated/private ones need one.
    const token = f.token;
    const result = carl.hf_catalog.importRepos(.{
        .io = io,
        .allocator = allocator,
        .api_base = f.api_base orelse carl.hf_catalog.DEFAULT_API_BASE,
        .repo_ids = repo_ids.items,
        .revision_override = f.revision,
        .token = token,
        .store_dir = store,
        .verify = !f.no_verify,
    }) catch |err| {
        log.err("hf-import failed: {}", .{err});
        std.process.exit(1);
    };
    defer result.deinit(allocator);
    try printSnapSummary(io, stdout, result.snap, result.stored_path);
    if (!result.snap.complete) {
        // Honest status: the snapshot is NOT marked complete without an
        // upstream comparison — exit 0 but say so loudly.
        try stdout.print("NOTE: snapshot not complete ({s})\n", .{result.snap.note});
    }
}

fn cmdHfDiff(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, args: []const [:0]const u8) !void {
    var f = try parseHfFlags(allocator, args);
    defer f.repos.deinit(allocator);
    const store = f.store orelse try defaultHfStore(allocator);
    const old = (try carl.hf_catalog.loadLatest(io, allocator, store)) orelse {
        log.err("no stored snapshot in '{s}' — run hf-import first", .{store});
        std.process.exit(1);
    };
    defer old.deinit(allocator);

    var repo_ids: std.ArrayList([]const u8) = .empty;
    defer repo_ids.deinit(allocator);
    // Re-fetch exactly what the stored snapshot claimed to cover, unless
    // explicit repo ids were given.
    const ids = if (f.repos.items.len > 0) f.repos.items else old.requested_repos;
    for (ids) |r| try repo_ids.append(allocator, r);

    const fresh = carl.hf_catalog.importRepos(.{
        .io = io,
        .allocator = allocator,
        .api_base = f.api_base orelse carl.hf_catalog.DEFAULT_API_BASE,
        .repo_ids = repo_ids.items,
        .revision_override = f.revision,
        .token = f.token,
        .store_dir = null,
        .verify = !f.no_verify,
    }) catch |err| {
        log.err("hf-diff refetch failed: {}", .{err});
        std.process.exit(1);
    };
    defer fresh.deinit(allocator);

    const report = try carl.hf_catalog.diffSnapshots(old, fresh.snap, allocator);
    defer report.deinit(allocator);
    try stdout.print("fresh={}\n", .{report.fresh});
    for (report.added) |a| try stdout.print("  ADDED    {s}\n", .{a});
    for (report.removed) |r| try stdout.print("  REMOVED  {s}\n", .{r});
    for (report.changed) |c| {
        try stdout.print("  CHANGED  {s}", .{c.repo});
        if (c.revision_changed) try stdout.print(" revision", .{});
        if (c.status_changed) try stdout.print(" status", .{});
        if (c.license_changed) try stdout.print(" license", .{});
        if (c.files_changed) try stdout.print(" files", .{});
        if (c.total_bytes_changed) try stdout.print(" total_bytes", .{});
        try stdout.print("\n", .{});
    }
}

fn cmdHfShow(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, args: []const [:0]const u8) !void {
    var f = try parseHfFlags(allocator, args);
    defer f.repos.deinit(allocator);
    const store = f.store orelse try defaultHfStore(allocator);
    const snap = (try carl.hf_catalog.loadLatest(io, allocator, store)) orelse {
        log.err("no stored snapshot in '{s}' — run hf-import first", .{store});
        std.process.exit(1);
    };
    defer snap.deinit(allocator);
    try printSnapSummary(io, stdout, snap, store);
}

fn cmdHfAvail(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, args: []const [:0]const u8) !void {
    var f = try parseHfFlags(allocator, args);
    defer f.repos.deinit(allocator);
    if (f.repos.items.len == 0) {
        log.err("usage: carl hf-avail <repo-id>... [--store dir]", .{});
        std.process.exit(1);
    }
    const store = f.store orelse try defaultHfStore(allocator);
    const snap = (try carl.hf_catalog.loadLatest(io, allocator, store)) orelse {
        log.err("no stored snapshot in '{s}' — run hf-import first", .{store});
        std.process.exit(1);
    };
    defer snap.deinit(allocator);

    // Freshness is REPORTED, never inferred: snapshot_time + age + the
    // complete flag's note. hf-diff remains the live-upstream comparison.
    const now_s: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const age = if (now_s >= snap.snapshot_time) now_s - snap.snapshot_time else 0;
    try stdout.print(
        \\freshness: snapshot_time={d} age_s={d} complete={} note={s} store={s}
        \\
    , .{
        snap.snapshot_time,
        age,
        snap.complete,
        if (snap.note.len > 0) snap.note else "-",
        store,
    });

    var all_available = true;
    for (f.repos.items) |repo_id| {
        const v = carl.hf_catalog.availability(snap, repo_id);
        all_available = all_available and v.redistributable;
        try stdout.print(
            "AVAIL    {s} state={s} redistributable={} detail={s}\n",
            .{ v.repo, v.state, v.redistributable, if (v.detail.len > 0) v.detail else "-" },
        );
        if (!v.redistributable) {
            // Spec §3: blocked for NEW redistribution; bytes already reseeded
            // are NOT recalled — say so explicitly.
            try stdout.print(
                "       ^ unavailable for new redistribution (already-reseeded bytes are not recalled)\n",
                .{},
            );
        }
    }
    if (!all_available) {
        // MUST flush before process.exit — exit skips the caller's deferred
        // flush and the verdicts would be lost (buffered writer).
        try stdout.flush();
        std.process.exit(3);
    }
}

// ---------------------------------------------------------------------------
// Qwencoin anchor commands (spec §3 + §6 badge 1)
// ---------------------------------------------------------------------------

/// Flags whose values must not be mistaken for positional args.
const anchor_value_flags = [_][]const u8{
    "--index",           "--out",      "--head-height",
    "--block-at-record", "--manifest", "--network",
    "--sk",              "--root",     "--leaves",
    "--block-ref",       "--block-id", "--anchored-at",
    "--required-depth",
};

fn anchorPositional(allocator: std.mem.Allocator, args: []const [:0]const u8) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer list.deinit(allocator);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (a.len > 1 and a[0] == '-') {
            for (anchor_value_flags) |vf| {
                if (std.mem.eql(u8, a, vf)) {
                    i += 1; // consume the flag's value
                    break;
                }
            }
            continue;
        }
        try list.append(allocator, a);
    }
    return list.toOwnedSlice(allocator);
}

fn readAnchorFile(io: std.Io, allocator: std.mem.Allocator, path: []const u8, what: []const u8) []const u8 {
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(8 << 20)) catch |err| {
        log.err("anchor: cannot read {s} '{s}': {}", .{ what, path, err });
        std.process.exit(1);
    };
    return data;
}

fn writeAnchorFile(io: std.Io, path: []const u8, data: []const u8) void {
    var file = std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true }) catch |err| {
        log.err("anchor: cannot write '{s}': {}", .{ path, err });
        std.process.exit(1);
    };
    defer file.close(io);
    file.writeStreamingAll(io, data) catch {
        log.err("anchor: cannot write '{s}'", .{path});
        std.process.exit(1);
    };
}

/// Read manifest files, decode, return canonical digests + free the raw bytes.
fn anchorManifestDigests(
    io: std.Io,
    allocator: std.mem.Allocator,
    paths: []const []const u8,
) !struct { digs: [][32]u8, raw: [][]const u8 } {
    var raw = std.ArrayList([]const u8).empty;
    errdefer {
        for (raw.items) |b| allocator.free(b);
        raw.deinit(allocator);
    }
    for (paths) |p| {
        try raw.append(allocator, readAnchorFile(io, allocator, p, "manifest"));
    }
    const digs = try carl.anchor.manifestDigests(allocator, raw.items);
    return .{ .digs = digs, .raw = raw.items };
}

fn cmdAnchorRoot(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, args: []const [:0]const u8) !void {
    const positional = try anchorPositional(allocator, args);
    defer allocator.free(positional);
    if (positional.len == 0) {
        log.err("usage: carl anchor-root <manifest.btr>... [--network mainnet|regtest]", .{});
        std.process.exit(1);
    }
    const net_s = parseFlag(args, "--network") orelse "mainnet";
    const net_byte: u8 = if (std.mem.eql(u8, net_s, "mainnet"))
        carl.anchor.NETWORK_MAINNET
    else if (std.mem.eql(u8, net_s, "regtest"))
        carl.anchor.NETWORK_REGTEST
    else {
        log.err("anchor-root: --network must be mainnet|regtest", .{});
        std.process.exit(1);
    };

    const md = try anchorManifestDigests(io, allocator, positional);
    defer {
        for (md.raw) |b| allocator.free(@constCast(b));
        allocator.free(md.raw);
        allocator.free(md.digs);
    }
    var batch = try carl.anchor.buildBatch(allocator, md.digs);
    defer batch.deinit(allocator);

    for (positional, md.digs) |p, d| {
        const h = hexOut(&d);
        try stdout.print("manifest: {s} digest={s}\n", .{ p, &h });
    }
    try stdout.print("leaves ({d}, sorted):\n", .{batch.leaf_count});
    for (batch.leaves, 0..) |l, i| {
        const h = hexOut(&l);
        try stdout.print("  [{d}] {s}\n", .{ i, &h });
    }
    const root_h = hexOut(&batch.root);
    try stdout.print("root: {s}\n", .{&root_h});
    try stdout.print("leaf_count: {d}\n", .{batch.leaf_count});
    const payload = carl.anchor.onChainPayload(batch.root, batch.leaf_count, net_byte);
    const payload_hex = hexOut(&payload);
    try stdout.print("payload: {s}{s}\n", .{ carl.anchor.PAYLOAD_MAGIC, &payload_hex });
    try stdout.flush();
}

fn cmdAnchorProof(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, args: []const [:0]const u8) !void {
    const positional = try anchorPositional(allocator, args);
    defer allocator.free(positional);
    if (positional.len == 0) {
        log.err("usage: carl anchor-proof <manifest.btr>... --index N --out FILE", .{});
        std.process.exit(1);
    }
    const index_s = parseFlag(args, "--index") orelse {
        log.err("anchor-proof: --index required", .{});
        std.process.exit(1);
    };
    const out_path = parseFlag(args, "--out") orelse {
        log.err("anchor-proof: --out required", .{});
        std.process.exit(1);
    };
    const index = std.fmt.parseUnsigned(u32, index_s, 10) catch {
        log.err("anchor-proof: --index is not a number", .{});
        std.process.exit(1);
    };

    const md = try anchorManifestDigests(io, allocator, positional);
    defer {
        for (md.raw) |b| allocator.free(@constCast(b));
        allocator.free(md.raw);
        allocator.free(md.digs);
    }
    var batch = try carl.anchor.buildBatch(allocator, md.digs);
    defer batch.deinit(allocator);

    var proof = carl.anchor.proofAt(allocator, batch, index) catch |err| {
        log.err("anchor-proof: bad --index {d}: {}", .{ index, err });
        std.process.exit(1);
    };
    defer proof.deinit(allocator);

    const wire = try carl.anchor.proofToBencode(allocator, proof);
    defer allocator.free(wire);
    writeAnchorFile(io, out_path, wire);

    const leaf_h = hexOut(&proof.leaf_digest);
    const root_h = hexOut(&batch.root);
    try stdout.print("leaf_index: {d}\n", .{proof.leaf_index});
    try stdout.print("leaf_digest: {s}\n", .{&leaf_h});
    try stdout.print("root: {s}\n", .{&root_h});
    try stdout.print("wrote {s} ({d} bytes)\n", .{ out_path, wire.len });
    try stdout.flush();
}

fn cmdAnchorRecord(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, args: []const [:0]const u8) !void {
    const required = [_][]const u8{ "--root", "--leaves", "--network", "--block-ref", "--block-id", "--anchored-at", "--required-depth", "--sk", "--out" };
    for (required) |f| {
        if (parseFlag(args, f) == null) {
            log.err("anchor-record: {s} required (see carl --help)", .{f});
            std.process.exit(1);
        }
    }
    var root: [32]u8 = undefined;
    if (!hexToArr(&root, parseFlag(args, "--root").?)) {
        log.err("anchor-record: --root is not 64 lowercase hex chars", .{});
        std.process.exit(1);
    }
    var block_id: [32]u8 = undefined;
    if (!hexToArr(&block_id, parseFlag(args, "--block-id").?)) {
        log.err("anchor-record: --block-id is not 64 lowercase hex chars", .{});
        std.process.exit(1);
    }
    const leaf_count = std.fmt.parseUnsigned(u32, parseFlag(args, "--leaves").?, 10) catch {
        log.err("anchor-record: --leaves is not a number", .{});
        std.process.exit(1);
    };
    const block_ref = std.fmt.parseUnsigned(u64, parseFlag(args, "--block-ref").?, 10) catch {
        log.err("anchor-record: --block-ref is not a number", .{});
        std.process.exit(1);
    };
    const anchored_at = std.fmt.parseInt(i64, parseFlag(args, "--anchored-at").?, 10) catch {
        log.err("anchor-record: --anchored-at is not a number", .{});
        std.process.exit(1);
    };
    const required_depth = std.fmt.parseUnsigned(u64, parseFlag(args, "--required-depth").?, 10) catch {
        log.err("anchor-record: --required-depth is not a number", .{});
        std.process.exit(1);
    };
    const sk = try parseMirrorSk(io, allocator, parseFlag(args, "--sk").?);

    var rec = carl.anchor.Record{
        .network = try allocator.dupe(u8, parseFlag(args, "--network").?),
        .block_ref = block_ref,
        .block_id = block_id,
        .anchored_at = anchored_at,
        .required_depth = required_depth,
        .batch_root = root,
        .leaf_count = leaf_count,
        .signer = try carl.secp.publicKeyFromSecret(sk),
        .signature = [_]u8{0} ** 64,
    };
    errdefer rec.deinit(allocator);
    carl.anchor.validateRecord(rec) catch {
        log.err("anchor-record: record failed structural validation", .{});
        std.process.exit(1);
    };
    try carl.anchor.signRecord(allocator, &rec, sk);
    const wire = try carl.anchor.canonicalBytes(allocator, rec);
    defer allocator.free(wire);
    writeAnchorFile(io, parseFlag(args, "--out").?, wire);

    const signer_hex = try keyHex(rec.signer, allocator);
    defer allocator.free(signer_hex);
    const sig_hex = hexOutN(&rec.signature, allocator);
    defer allocator.free(sig_hex);
    const root_hex = hexOut(&rec.batch_root);
    try stdout.print(
        \\wrote anchor record to {s} ({d} bytes)
        \\network:      {s}
        \\block_ref:    {d}
        \\required_depth: {d}
        \\anchored_at:  {d}
        \\leaf_count:   {d}
        \\root:         {s}
        \\signer:       {s}
        \\signature:    {s}
        \\
    , .{
        parseFlag(args, "--out").?, wire.len,        rec.network,    rec.block_ref,
        rec.required_depth,         rec.anchored_at, rec.leaf_count, &root_hex,
        signer_hex,                 sig_hex,
    });
    try stdout.flush();
}

fn cmdAnchorCheck(io: std.Io, allocator: std.mem.Allocator, stdout: anytype, args: []const [:0]const u8) !void {
    const positional = try anchorPositional(allocator, args);
    defer allocator.free(positional);
    if (positional.len != 2) {
        log.err("usage: carl anchor-check <record.btr> <proof.btr> --head-height N [--block-at-record HEX] [--manifest manifest.btr]", .{});
        std.process.exit(1);
    }
    const head_s = parseFlag(args, "--head-height") orelse {
        log.err("anchor-check: --head-height required (chain observation)", .{});
        std.process.exit(1);
    };
    const head_height = std.fmt.parseUnsigned(u64, head_s, 10) catch {
        log.err("anchor-check: --head-height is not a number", .{});
        std.process.exit(1);
    };
    var block_at_record: ?[32]u8 = null;
    if (parseFlag(args, "--block-at-record")) |bar_s| {
        var bid: [32]u8 = undefined;
        if (!hexToArr(&bid, bar_s)) {
            log.err("anchor-check: --block-at-record is not 64 lowercase hex chars", .{});
            std.process.exit(1);
        }
        block_at_record = bid;
    }

    const rec_bytes = readAnchorFile(io, allocator, positional[0], "anchor record");
    defer allocator.free(rec_bytes);
    const rec = carl.anchor.decodeRecord(allocator, rec_bytes) catch |err| {
        log.err("anchor-check: bad record '{s}': {}", .{ positional[0], err });
        std.process.exit(1);
    };
    defer rec.deinit(allocator);

    const proof_bytes = readAnchorFile(io, allocator, positional[1], "proof");
    defer allocator.free(proof_bytes);
    var proof = carl.anchor.proofFromBencode(allocator, proof_bytes) catch |err| {
        log.err("anchor-check: bad proof '{s}': {}", .{ positional[1], err });
        std.process.exit(1);
    };
    defer proof.deinit(allocator);

    var manifest_published_at: ?i64 = null;
    if (parseFlag(args, "--manifest")) |mp| {
        const mb = readAnchorFile(io, allocator, mp, "manifest");
        defer allocator.free(mb);
        var m = carl.manifest.decode(allocator, mb) catch |err| {
            log.err("anchor-check: bad manifest '{s}': {}", .{ mp, err });
            std.process.exit(1);
        };
        manifest_published_at = m.published_at;
        m.deinit(allocator);
    }

    const sig_ok = carl.anchor.verifyRecordSignature(allocator, rec) catch false;
    const state = carl.anchor.classify(.{
        .record = rec,
        .proof = proof,
        .observation = .{ .head_height = head_height, .block_at_record = block_at_record },
        .record_signature_valid = sig_ok,
        .manifest_published_at = manifest_published_at,
    });

    const root_hex = hexOut(&rec.batch_root);
    const leaf_hex = hexOut(&proof.leaf_digest);
    try stdout.print(
        \\record:   network={s} block_ref={d} required_depth={d} anchored_at={d} leaf_count={d} root={s} signature={}
        \\proof:    leaf_index={d} steps={d} leaf_digest={s}
        \\state:    {s} admissible={}
        \\
    , .{
        rec.network,     rec.block_ref,    rec.required_depth,
        rec.anchored_at, rec.leaf_count,   &root_hex,
        sig_ok,          proof.leaf_index, proof.steps.len,
        &leaf_hex,       @tagName(state),  carl.anchor.admissible(state),
    });
    if (!carl.anchor.admissible(state)) {
        try stdout.print(
            "^ not selectable: only `confirmed` is admissible (a hash on chain is never sufficient by itself)\n",
            .{},
        );
    }
    // MUST flush before process.exit (buffered writer).
    try stdout.flush();
    std.process.exit(if (carl.anchor.admissible(state)) 0 else 3);
}

/// `carl run-gate` — the run gate (spec S3): trusted manifest + anchor ->
/// adopt/fetch -> full-file verify -> atomic immutable admission -> exact
/// objects for the runner. Every failure state is explicit; no bypass.
fn cmdRunGate(
    io: std.Io,
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
    args: []const [:0]const u8,
) !void {
    const usage = "usage: carl run-gate --manifest <envelope.btr> --record <record.btr> --proof <proof.btr> --head-height N --store <dir> [--source <base-url>]... [--block-at-record HEX] [--trust-record <record.btr>] [--profile <profile.btr>] [--hf-store <dir>] [--fast-adopt] [--free-bytes N] [--runner <path>]";
    const manifest_path = parseFlag(args, "--manifest") orelse {
        log.err("{s}", .{usage});
        std.process.exit(1);
    };
    const record_path = parseFlag(args, "--record") orelse {
        log.err("{s}", .{usage});
        std.process.exit(1);
    };
    const proof_path = parseFlag(args, "--proof") orelse {
        log.err("{s}", .{usage});
        std.process.exit(1);
    };
    const store_dir = parseFlag(args, "--store") orelse {
        log.err("{s}", .{usage});
        std.process.exit(1);
    };
    const head_s = parseFlag(args, "--head-height") orelse {
        log.err("run-gate: --head-height required (chain observation)", .{});
        std.process.exit(1);
    };
    const head_height = std.fmt.parseUnsigned(u64, head_s, 10) catch {
        log.err("run-gate: --head-height is not a number", .{});
        std.process.exit(1);
    };

    var block_at_record: ?[32]u8 = null;
    if (parseFlag(args, "--block-at-record")) |bar_s| {
        var bid: [32]u8 = undefined;
        if (!hexToArr(&bid, bar_s)) {
            log.err("run-gate: --block-at-record is not 64 lowercase hex chars", .{});
            std.process.exit(1);
        }
        block_at_record = bid;
    }

    const sources = try parseFlagAll(args, "--source", allocator);
    defer allocator.free(sources);

    const envelope_bytes = readAnchorFile(io, allocator, manifest_path, "manifest envelope");
    defer allocator.free(envelope_bytes);

    // Trust record: explicit file (must decode, validate, and verify) or the
    // active store / bundled pinned root.
    var trust_rec: carl.trust.TrustRecord = undefined;
    var trust_source: []const u8 = "?";
    if (parseFlag(args, "--trust-record")) |tp| {
        const tb = readAnchorFile(io, allocator, tp, "trust record");
        defer allocator.free(tb);
        trust_rec = carl.trust.decode(allocator, tb) catch |err| {
            log.err("run-gate: bad trust record '{s}': {}", .{ tp, err });
            std.process.exit(1);
        };
        carl.trust.validate(trust_rec) catch |err| {
            log.err("run-gate: trust record '{s}' invalid: {}", .{ tp, err });
            std.process.exit(1);
        };
        if (!try carl.trust.verifySignature(trust_rec, allocator)) {
            log.err("run-gate: trust record '{s}' signature invalid", .{tp});
            std.process.exit(1);
        }
        trust_source = tp;
    } else {
        const active = carl.trust.loadActive(ctx, allocator) catch |err| {
            log.err("run-gate: cannot load active trust record: {}", .{err});
            std.process.exit(1);
        };
        trust_rec = active.record;
        trust_source = @tagName(active.source);
    }
    defer trust_rec.deinit(allocator);

    const rec_bytes = readAnchorFile(io, allocator, record_path, "anchor record");
    defer allocator.free(rec_bytes);
    const rec = carl.anchor.decodeRecord(allocator, rec_bytes) catch |err| {
        log.err("run-gate: bad anchor record '{s}': {}", .{ record_path, err });
        std.process.exit(1);
    };
    defer rec.deinit(allocator);

    const proof_bytes = readAnchorFile(io, allocator, proof_path, "proof");
    defer allocator.free(proof_bytes);
    var proof = carl.anchor.proofFromBencode(allocator, proof_bytes) catch |err| {
        log.err("run-gate: bad proof '{s}': {}", .{ proof_path, err });
        std.process.exit(1);
    };
    defer proof.deinit(allocator);

    var profile: ?carl.manifest.RunProfile = null;
    if (parseFlag(args, "--profile")) |pp| {
        const pb = readAnchorFile(io, allocator, pp, "run profile");
        defer allocator.free(pb);
        profile = carl.manifest.decodeProfile(allocator, pb) catch |err| {
            log.err("run-gate: bad run profile '{s}': {}", .{ pp, err });
            std.process.exit(1);
        };
    }
    defer if (profile) |*p| p.deinit(allocator);

    var snap: ?carl.hf_catalog.Snapshot = null;
    if (parseFlag(args, "--hf-store")) |hs| {
        snap = carl.hf_catalog.loadLatest(io, allocator, hs) catch |err| {
            log.err("run-gate: cannot load catalog snapshot from '{s}': {}", .{ hs, err });
            std.process.exit(1);
        };
    }
    defer if (snap) |*s| s.deinit(allocator);

    var opts = carl.rungate.Options{
        .io = io,
        .allocator = allocator,
        .now = @intCast(std.Io.Clock.real.now(io).toSeconds()),
        .envelope_bytes = envelope_bytes,
        .trust_record = &trust_rec,
        .anchor_record = &rec,
        .anchor_proof = &proof,
        .head_height = head_height,
        .block_at_record = block_at_record,
        .store_dir = store_dir,
        .fetch_bases = sources,
        .fast_adopt = parseFlagPresent(args, "--fast-adopt"),
    };
    if (profile) |*p| opts.profile = p;
    if (snap) |*s| opts.hf_snapshot = s;
    if (parseFlag(args, "--free-bytes")) |fb_s| {
        opts.disk_free_bytes = std.fmt.parseUnsigned(u64, fb_s, 10) catch {
            log.err("run-gate: --free-bytes is not a number", .{});
            std.process.exit(1);
        };
    }
    // Spec §3 failure state "missing runtime": when the operator names the
    // runtime the runner opens from, the gate fails closed if it is absent.
    if (parseFlag(args, "--runner")) |rp| opts.runner_path = rp;

    var rep = carl.rungate.run(opts) catch |err| {
        // Explicit failure states (spec S3): structured, never a bypass.
        // rc 3 = anchor not admissible (consistent with anchor-check);
        // rc 1 = every other gate failure.
        try stdout.print("run-gate: FAIL {s}\n", .{@errorName(err)});
        try stdout.flush();
        std.process.exit(if (err == error.NotAdmissible) 3 else 1);
    };
    defer rep.deinit(allocator);

    const md_hex = hexOut(&rep.manifest_digest);
    const signer_hex = try keyHex(rep.release.mirror_signer, allocator);
    defer allocator.free(signer_hex);
    const trust_signer_hex = try keyHex(trust_rec.signer, allocator);
    defer allocator.free(trust_signer_hex);

    try stdout.print(
        \\manifest:   repo={s} rev={s} provider={s} license={s} redistribution={s}
        \\            signer={s} digest={s}
        \\anchor:     state={s} admissible={} network={s} block_ref={d} required_depth={d}
        \\availability: {s} {s}
        \\trust:      source={s} signer={s}
        \\
    , .{
        rep.release.repo_id,                      rep.release.upstream_revision,
        rep.release.provider,                     rep.release.license,
        @tagName(rep.release.redistribution),     signer_hex,
        &md_hex,                                  @tagName(rep.anchor_state),
        carl.anchor.admissible(rep.anchor_state), rec.network,
        rec.block_ref,                            rec.required_depth,
        rep.availability_state,                   rep.availability_detail,
        trust_source,                             trust_signer_hex,
    });
    for (rep.entries) |e| {
        try stdout.print(
            \\  [{s:<7}] {s} ({d} B) sha256={s} -> {s}{s}
            \\
        , .{
            @tagName(e.outcome), e.path,                                                        e.byte_length, &e.sha256_hex,
            e.object_path,       if (e.rehash_skipped) " (rehash skipped: fast-adopt)" else "",
        });
    }
    try stdout.print(
        \\gate: ADMITTED adopted={d} fetched={d} store={s}
        \\
    , .{ rep.adopted_count, rep.fetched_count, store_dir });
    if (rep.profile_runner.len != 0) {
        try stdout.print("profile:  runner={s} (release digest bound)\n", .{rep.profile_runner});
    }
    try stdout.print("RUN_GATE_OK\n", .{});
    // MUST flush before any process.exit (buffered writer).
    try stdout.flush();
}

/// `carl hf-adopt` — zero-redownload reuse (spec S3 / Stage 2): adopt
/// existing verified HF cache bytes into the content-addressed object store
/// so the run gate reuses them without re-downloading.
fn cmdHfAdopt(
    io: std.Io,
    ctx: carl.nostr_config.Context,
    allocator: std.mem.Allocator,
    stdout: anytype,
    args: []const [:0]const u8,
) !void {
    const usage = "usage: carl hf-adopt --manifest <envelope.btr> --cache <hf-cache-root> --store <dir> [--trust-record <record.btr>]";
    const manifest_path = parseFlag(args, "--manifest") orelse {
        log.err("{s}", .{usage});
        std.process.exit(1);
    };
    const cache_root = parseFlag(args, "--cache") orelse {
        log.err("{s}", .{usage});
        std.process.exit(1);
    };
    const store_dir = parseFlag(args, "--store") orelse {
        log.err("{s}", .{usage});
        std.process.exit(1);
    };

    const envelope_bytes = readAnchorFile(io, allocator, manifest_path, "manifest envelope");
    defer allocator.free(envelope_bytes);

    // Trust record: explicit file (must decode, validate, and verify) or the
    // active store / bundled pinned root (same resolution as run-gate).
    var trust_rec: carl.trust.TrustRecord = undefined;
    var trust_source: []const u8 = "?";
    if (parseFlag(args, "--trust-record")) |tp| {
        const tb = readAnchorFile(io, allocator, tp, "trust record");
        defer allocator.free(tb);
        trust_rec = carl.trust.decode(allocator, tb) catch |err| {
            log.err("hf-adopt: bad trust record '{s}': {}", .{ tp, err });
            std.process.exit(1);
        };
        carl.trust.validate(trust_rec) catch |err| {
            log.err("hf-adopt: trust record '{s}' invalid: {}", .{ tp, err });
            std.process.exit(1);
        };
        if (!try carl.trust.verifySignature(trust_rec, allocator)) {
            log.err("hf-adopt: trust record '{s}' signature invalid", .{tp});
            std.process.exit(1);
        }
        trust_source = tp;
    } else {
        const active = carl.trust.loadActive(ctx, allocator) catch |err| {
            log.err("hf-adopt: cannot load active trust record: {}", .{err});
            std.process.exit(1);
        };
        trust_rec = active.record;
        trust_source = @tagName(active.source);
    }
    defer trust_rec.deinit(allocator);

    var rep = carl.rungate.adoptFromCache(.{
        .io = io,
        .allocator = allocator,
        .now = @intCast(std.Io.Clock.real.now(io).toSeconds()),
        .envelope_bytes = envelope_bytes,
        .trust_record = &trust_rec,
        .store_dir = store_dir,
        .cache_root = cache_root,
    }) catch |err| {
        try stdout.print("hf-adopt: FAIL {s}\n", .{@errorName(err)});
        try stdout.flush();
        std.process.exit(1);
    };
    defer rep.deinit(allocator);

    const md_hex = hexOut(&rep.manifest_digest);
    const signer_hex = try keyHex(rep.release.mirror_signer, allocator);
    defer allocator.free(signer_hex);

    try stdout.print(
        \\manifest:   repo={s} rev={s} license={s} redistribution={s}
        \\            signer={s} digest={s}
        \\trust:      source={s}
        \\
    , .{
        rep.release.repo_id, rep.release.upstream_revision,
        rep.release.license, @tagName(rep.release.redistribution),
        signer_hex,          &md_hex,
        trust_source,
    });
    for (rep.entries) |e| {
        const extra = switch (e.outcome) {
            .adopted => "",
            .already => " (object already in store; re-verified)",
            .missing => " (no cache file; run-gate fetches from mirror)",
            .corrupt => " (bytes disagree with manifest; NOT admitted)",
        };
        try stdout.print(
            \\  [{s:<7}] {s} ({d} B) sha256={s} {s}{s}
            \\
        , .{ @tagName(e.outcome), e.path, e.byte_length, &e.sha256_hex, e.detail_path, extra });
    }
    try stdout.print(
        \\gate: ADOPT adopted={d} already={d} missing={d} corrupt={d} store={s}
        \\
    , .{ rep.adopted_count, rep.already_count, rep.missing_count, rep.corrupt_count, store_dir });
    if (rep.corrupt_count != 0) {
        // Explicit failure state (spec S3): corrupt cache bytes are reported,
        // never admitted, never bypassed.
        try stdout.print("hf-adopt: FAIL HashMismatch corrupt={d}\n", .{rep.corrupt_count});
        try stdout.flush();
        std.process.exit(1);
    }
    try stdout.print("HF_ADOPT_OK\n", .{});
    // MUST flush before any process.exit (buffered writer).
    try stdout.flush();
}

fn hexToArr(out: *[32]u8, s: []const u8) bool {
    if (s.len != 64) return false;
    carl.secp.fromHex(s, out) catch return false;
    return true;
}

// -------------------------------------------------------------------------
// `carl offer-sign` / `offer-show` / `offer-liveness` — worker offer records
// (spec §5 "Advertise"): self-signed short-lived offers, their inspection,
// and rate-limited onion liveness probes.
// -------------------------------------------------------------------------

fn cmdOfferSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const usage =
        \\usage: carl offer-sign --endpoint <v3.onion[:port]> --run-profile-id HEX64
        \\           --model-digest HEX64 [--tool NAME]... [--context-limit N]
        \\           [--price N] [--currency CODE] [--payout ADDR]
        \\           [--verification-profile TOKEN] [--expires-in-days N | --expires-at EPOCH]
        \\           [--concurrency N] (--sk HEX64 | --sk-file PATH) [--out offer.btr]
        \\
    ;
    // Endpoint: must be a valid v3 onion endpoint (clearnet endpoints rejected).
    const endpoint = parseFlag(extra_args, "--endpoint") orelse {
        log.err("offer-sign: --endpoint required\n{s}", .{usage});
        std.process.exit(1);
    };
    if (!carl.onion.isValidV3Endpoint(endpoint)) {
        log.err("offer-sign: '{s}' is not a valid v3 onion endpoint", .{endpoint});
        std.process.exit(1);
    }
    // Digests.
    var run_profile_id: [32]u8 = undefined;
    if (!hexToArr(&run_profile_id, parseFlag(extra_args, "--run-profile-id") orelse {
        log.err("offer-sign: --run-profile-id required (64 hex chars)\n{s}", .{usage});
        std.process.exit(1);
    })) {
        log.err("offer-sign: --run-profile-id must be 64 lowercase hex chars", .{});
        std.process.exit(1);
    }
    var model_digest: [32]u8 = undefined;
    if (!hexToArr(&model_digest, parseFlag(extra_args, "--model-digest") orelse {
        log.err("offer-sign: --model-digest required (64 hex chars)\n{s}", .{usage});
        std.process.exit(1);
    })) {
        log.err("offer-sign: --model-digest must be 64 lowercase hex chars", .{});
        std.process.exit(1);
    }
    // Tools: repeatable; sorted + deduped here so the record is canonical.
    const tool_args = try parseFlagAll(extra_args, "--tool", allocator);
    defer allocator.free(tool_args);
    var tools: std.ArrayList([]const u8) = .empty;
    defer tools.deinit(allocator);
    for (tool_args) |t| {
        var dup = false;
        for (tools.items) |e| {
            if (std.mem.eql(u8, e, t)) dup = true;
        }
        if (!dup) try tools.append(allocator, try allocator.dupe(u8, t));
    }
    std.mem.sort([]const u8, tools.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lt);
    const context_limit = std.fmt.parseUnsigned(
        u64,
        parseFlag(extra_args, "--context-limit") orelse "8192",
        10,
    ) catch {
        log.err("offer-sign: --context-limit must be a number", .{});
        std.process.exit(1);
    };
    const price = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--price") orelse "0", 10) catch {
        log.err("offer-sign: --price must be a number", .{});
        std.process.exit(1);
    };
    const currency = parseFlag(extra_args, "--currency") orelse "free";
    // Free workers have no payout rail ("none" sentinel — the field must stay
    // non-empty/printable per the record grammar); paid offers must name one.
    const payout = parseFlag(extra_args, "--payout") orelse blk: {
        if (price > 0) {
            log.err("offer-sign: paid offers (price > 0) require --payout <address>", .{});
            std.process.exit(1);
        }
        break :blk "none";
    };
    const verification_profile = parseFlag(extra_args, "--verification-profile") orelse "none";
    const concurrency = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--concurrency") orelse "0", 10) catch {
        log.err("offer-sign: --concurrency must be a number", .{});
        std.process.exit(1);
    };
    // Expiry: --expires-at epoch or --expires-in-days (default 1 day — offers
    // are short-lived by design).
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const expires_at: i64 = blk: {
        if (parseFlag(extra_args, "--expires-at")) |s| {
            break :blk std.fmt.parseInt(i64, s, 10) catch {
                log.err("offer-sign: --expires-at must be an integer epoch", .{});
                std.process.exit(1);
            };
        }
        const days = std.fmt.parseUnsigned(u32, parseFlag(extra_args, "--expires-in-days") orelse "1", 10) catch {
            log.err("offer-sign: --expires-in-days must be a number", .{});
            std.process.exit(1);
        };
        break :blk now + @as(i64, @intCast(days)) * 86_400;
    };
    // Signing key = worker identity (self-signed offer).
    var sk: carl.secp.SecretKey = undefined;
    if (parseFlag(extra_args, "--sk")) |sk_hex| {
        if (sk_hex.len != 64 or !hexToArr(&sk, sk_hex)) {
            log.err("offer-sign: --sk must be 64 lowercase hex chars", .{});
            std.process.exit(1);
        }
    } else if (parseFlag(extra_args, "--sk-file")) |sk_path| {
        sk = parseMirrorSk(io, allocator, sk_path) catch {
            log.err("offer-sign: cannot read --sk-file '{s}'", .{sk_path});
            std.process.exit(1);
        };
    } else {
        log.err("offer-sign: need --sk <64hex> or --sk-file <path>\n{s}", .{usage});
        std.process.exit(1);
    }
    const worker_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("offer-sign: invalid worker secret key", .{});
        std.process.exit(1);
    };

    var offer = carl.offer.WorkerOffer{
        .version = carl.offer.OFFER_VERSION,
        .worker_key = worker_key,
        .endpoint = try allocator.dupe(u8, endpoint),
        .run_profile_id = run_profile_id,
        .model_digest = model_digest,
        .tools = try tools.toOwnedSlice(allocator),
        .context_limit = context_limit,
        .price = price,
        .currency = try allocator.dupe(u8, currency),
        .payout_address = try allocator.dupe(u8, payout),
        .verification_profile = try allocator.dupe(u8, verification_profile),
        .expires_at = expires_at,
        .concurrency = concurrency,
        .signature = [_]u8{0} ** 64,
    };
    defer offer.deinit(allocator);

    try carl.offer.validateOffer(offer); // structured field errors, fail closed
    offer.signature = try carl.offer.signOffer(offer, allocator, sk);

    const wire = try carl.offer.encodeOffer(allocator, offer);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "offer.btr";
    var file = try std.Io.Dir.cwd().createFile(io, out_path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, wire);

    const id = try carl.offer.offerId(offer, allocator);
    var id_hex: [64]u8 = undefined;
    carl.secp.toHex(&id, &id_hex);
    const wk_hex = try keyHex(worker_key, allocator);
    defer allocator.free(wk_hex);
    try stdout.print("wrote worker offer to {s} ({d} bytes)\n", .{ out_path, wire.len });
    try stdout.print("offer_id:     {s}\n", .{&id_hex});
    try stdout.print("worker_key:   {s}\n", .{wk_hex});
    try stdout.print("endpoint:     {s}\n", .{offer.endpoint});
    try stdout.print("expires_at:   {d}\n", .{expires_at});
    try stdout.flush();
}

fn cmdOfferShow(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    if (extra_args.len < 1) {
        log.err("usage: carl offer-show <offer.btr>", .{});
        std.process.exit(1);
    }
    const path = extra_args[0];
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 20)) catch |err| {
        log.err("offer-show: cannot read '{s}': {}", .{ path, err });
        std.process.exit(1);
    };
    defer allocator.free(data);
    var offer = carl.offer.decodeOffer(allocator, data) catch |err| {
        log.err("offer-show: '{s}' is not a valid worker offer: {}", .{ path, err });
        std.process.exit(1);
    };
    defer offer.deinit(allocator);

    const sig_ok = try carl.offer.verifyOfferSignature(offer, allocator);
    const id = try carl.offer.offerId(offer, allocator);
    var id_hex: [64]u8 = undefined;
    carl.secp.toHex(&id, &id_hex);
    const wk_hex = try keyHex(offer.worker_key, allocator);
    defer allocator.free(wk_hex);
    try stdout.print("offer_id:     {s}\n", .{&id_hex});
    try stdout.print("worker_key:   {s}\n", .{wk_hex});
    try stdout.print("endpoint:     {s}\n", .{offer.endpoint});
    var rp_hex: [64]u8 = undefined;
    carl.secp.toHex(&offer.run_profile_id, &rp_hex);
    var md_hex: [64]u8 = undefined;
    carl.secp.toHex(&offer.model_digest, &md_hex);
    try stdout.print("run_profile:  {s}\n", .{&rp_hex});
    try stdout.print("model:        {s}\n", .{&md_hex});
    try stdout.print("tools:        {s}\n", .{if (offer.tools.len == 0) "(none)" else ""});
    for (offer.tools) |t| try stdout.print("  - {s}\n", .{t});
    try stdout.print("context:      {d}\n", .{offer.context_limit});
    try stdout.print("price:        {d} {s}\n", .{ offer.price, offer.currency });
    try stdout.print("payout:       {s}\n", .{offer.payout_address});
    try stdout.print("verification: {s}\n", .{offer.verification_profile});
    try stdout.print("expires_at:   {d}\n", .{offer.expires_at});
    try stdout.print("concurrency:  {d}\n", .{offer.concurrency});
    try stdout.print("signature:    {s}\n", .{if (sig_ok) "valid (self-signed by worker_key)" else "INVALID"});
    const now_s: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const expired = carl.offer.isExpired(offer, now_s);
    try stdout.print("expired:      {s}\n", .{if (expired) "yes (offer is stale — not admissible)" else "no"});
    try stdout.flush();
    if (!sig_ok) std.process.exit(1);
    if (expired) std.process.exit(3);
}

fn cmdOfferLiveness(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    if (extra_args.len < 1) {
        log.err("usage: carl offer-liveness <offer.btr> --proxy socks5h://127.0.0.1:9050 [--state <path>] [--min-interval <secs>]", .{});
        std.process.exit(1);
    }
    const path = extra_args[0];
    const px = parseProxy(extra_args) orelse {
        log.err("offer-liveness: --proxy socks5h://... is required (liveness is checked over onion)", .{});
        std.process.exit(1);
    };
    // Tor-down gate: a dead SOCKS route means the CHECK cannot run (verdict
    // would be a lie), distinct from "worker down" (check ran, dead).
    const st = carl.proxy.classifySocks5(io, allocator, px, 5).state;
    if (st == .not_running or st == .timeout) {
        log.err(
            "offer-liveness: tor/SOCKS proxy {s}:{d} unreachable ({s}): cannot check liveness — failing closed (no clearnet fallback)",
            .{ px.host, px.port, @tagName(st) },
        );
        std.process.exit(1);
    }
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 20)) catch |err| {
        log.err("offer-liveness: cannot read '{s}': {}", .{ path, err });
        std.process.exit(1);
    };
    defer allocator.free(data);
    var offer = carl.offer.decodeOffer(allocator, data) catch |err| {
        log.err("offer-liveness: '{s}' is not a valid worker offer: {}", .{ path, err });
        std.process.exit(1);
    };
    defer offer.deinit(allocator);
    if (!try carl.offer.verifyOfferSignature(offer, allocator)) {
        log.err("offer-liveness: offer signature invalid — probing an unauthenticated endpoint", .{});
        std.process.exit(1);
    }
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const min_interval = std.fmt.parseInt(i64, parseFlag(extra_args, "--min-interval") orelse "300", 10) catch {
        log.err("offer-liveness: --min-interval must be an integer", .{});
        std.process.exit(1);
    };
    // Rate-limited: a cached verdict within the interval is reported, not
    // re-probed (spec §5: "verify liveness over onion, subject to rate limits").
    const state_path = parseFlag(extra_args, "--state") orelse "offer-liveness.state";
    var cached: ?carl.offer.LivenessState = null;
    if (std.Io.Dir.cwd().access(io, state_path, .{})) {
        const sdata = std.Io.Dir.cwd().readFileAlloc(io, state_path, allocator, .limited(4096)) catch null;
        if (sdata) |sd| {
            defer allocator.free(sd);
            if (carl.offer.decodeLivenessState(allocator, sd)) |cs| {
                cached = cs;
            } else |_| {}
        }
    } else |_| {}
    if (cached) |cs| {
        // A cached verdict only applies to the SAME worker identity.
        if (std.mem.eql(u8, &cs.worker_key, &offer.worker_key) and !carl.offer.probeAllowed(cs.last_probe, now, min_interval)) {
            try stdout.print("liveness:    {s} (cached, probe {d}s ago — rate-limited)\n", .{ cs.result.token(), now - cs.last_probe });
            try stdout.print("detail:       {s}\n", .{cs.detail});
            try stdout.flush();
            const dead = cs.result == .dead;
            cs.deinit(allocator);
            if (dead) std.process.exit(3);
            return;
        }
        cs.deinit(allocator);
    }
    const probe = carl.offer.probeHealth(io, allocator, px, offer.endpoint) catch |err| {
        log.err("offer-liveness: probe failed: {}", .{err});
        std.process.exit(1);
    };
    // Persist the verdict bound to this worker key.
    const verdict = carl.offer.LivenessState{
        .worker_key = offer.worker_key,
        .last_probe = now,
        .result = if (probe.alive) .alive else .dead,
        .detail = probe.detail,
    };
    defer verdict.deinit(allocator);
    if (carl.offer.encodeLivenessState(allocator, verdict)) |wire| {
        defer allocator.free(wire);
        if (std.Io.Dir.cwd().createFile(io, state_path, .{ .truncate = true })) |f| {
            defer f.close(io);
            f.writeStreamingAll(io, wire) catch {};
        } else |_| {}
    } else |_| {}
    try stdout.print("liveness:    {s} (rtt {d}ms)\n", .{ if (probe.alive) "alive" else "dead", probe.rtt_ms });
    try stdout.print("detail:       {s}\n", .{probe.detail});
    try stdout.flush();
    if (!probe.alive) std.process.exit(3);
}

// -------------------------------------------------------------------------
// `carl schedule` — the scheduling engine over a pool of signed offers
// (spec §5 "Schedule", Stage 3): explicit model + verification mode, context/
// capacity/price-ceiling filters, warm-worker preference, sticky multi-turn,
// structured capacity errors, never a silent reroute or model switch.
// -------------------------------------------------------------------------

fn cmdSchedule(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const usage =
        \\usage: carl schedule --model-digest HEX64 --offer offer.btr [--offer ...]
        \\           [--verification-profile TOKEN] [--run-profile-id HEX64]
        \\           [--tool NAME]... [--context-used N] [--output-reserve N]
        \\           [--billing free|paid] [--price-ceiling N] [--currency CODE]
        \\           [--capacity HEX64=N]... [--warm HEX64]...
        \\           [--queue interactive|batch] [--session-key HEX64] [--sticky-file PATH]
        \\
    ;
    var model_digest: [32]u8 = undefined;
    if (!hexToArr(&model_digest, parseFlag(extra_args, "--model-digest") orelse {
        log.err("schedule: --model-digest required (64 hex chars)\n{s}", .{usage});
        std.process.exit(1);
    })) {
        log.err("schedule: --model-digest must be 64 lowercase hex chars", .{});
        std.process.exit(1);
    }
    const verification_profile = parseFlag(extra_args, "--verification-profile") orelse "standard";
    var run_profile_id: ?[32]u8 = null;
    if (parseFlag(extra_args, "--run-profile-id")) |s| {
        var rpid: [32]u8 = undefined;
        if (!hexToArr(&rpid, s)) {
            log.err("schedule: --run-profile-id must be 64 lowercase hex chars", .{});
            std.process.exit(1);
        }
        run_profile_id = rpid;
    }
    // Required tools: repeatable, sorted + deduped (the engine demands
    // canonical order — malformed policy fails closed).
    const tool_args = try parseFlagAll(extra_args, "--tool", allocator);
    defer allocator.free(tool_args);
    var tools: std.ArrayList([]const u8) = .empty;
    defer tools.deinit(allocator);
    for (tool_args) |t| {
        var dup = false;
        for (tools.items) |e| {
            if (std.mem.eql(u8, e, t)) dup = true;
        }
        if (!dup) try tools.append(allocator, t);
    }
    std.mem.sort([]const u8, tools.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lt);

    const context_used = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--context-used") orelse "0", 10) catch {
        log.err("schedule: --context-used must be a number", .{});
        std.process.exit(1);
    };
    const output_reserve = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--output-reserve") orelse "512", 10) catch {
        log.err("schedule: --output-reserve must be a number", .{});
        std.process.exit(1);
    };

    // Billing: opt-in. free (default) admits price==0 offers only; paid
    // admits price <= ceiling AND currency match.
    var billing: carl.scheduler.Billing = .free_only;
    if (parseFlag(extra_args, "--billing")) |b| {
        if (std.mem.eql(u8, b, "free")) {
            billing = .free_only;
        } else if (std.mem.eql(u8, b, "paid")) {
            const ceiling = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--price-ceiling") orelse {
                log.err("schedule: --billing paid requires --price-ceiling N", .{});
                std.process.exit(1);
            }, 10) catch {
                log.err("schedule: --price-ceiling must be a number", .{});
                std.process.exit(1);
            };
            const currency = parseFlag(extra_args, "--currency") orelse {
                log.err("schedule: --billing paid requires --currency CODE", .{});
                std.process.exit(1);
            };
            billing = .{ .paid = .{ .ceiling_micro = ceiling, .currency = currency } };
        } else {
            log.err("schedule: --billing must be free|paid", .{});
            std.process.exit(1);
        }
    }

    var queue_class: carl.scheduler.QueueClass = .interactive;
    if (parseFlag(extra_args, "--queue")) |q| {
        if (std.mem.eql(u8, q, "batch")) {
            queue_class = .batch;
        } else if (!std.mem.eql(u8, q, "interactive")) {
            log.err("schedule: --queue must be interactive|batch", .{});
            std.process.exit(1);
        }
    }

    // Sticky session: session key (high entropy) + the persisted sticky map
    // file. Missing file = no prior binding (first turn of the session).
    var sticky_session_key: ?[32]u8 = null;
    var sticky_file: ?[]const u8 = null;
    if (parseFlag(extra_args, "--session-key")) |s| {
        var sk: [32]u8 = undefined;
        if (!hexToArr(&sk, s)) {
            log.err("schedule: --session-key must be 64 lowercase hex chars", .{});
            std.process.exit(1);
        }
        sticky_session_key = sk;
        sticky_file = parseFlag(extra_args, "--sticky-file") orelse {
            log.err("schedule: --session-key requires --sticky-file PATH", .{});
            std.process.exit(1);
        };
    } else if (parseFlag(extra_args, "--sticky-file") != null) {
        log.err("schedule: --sticky-file requires --session-key", .{});
        std.process.exit(1);
    }
    var sticky_map = carl.scheduler.emptyStickyMap;
    // Ownership: the decoded/rebound map is freed exactly once at scope exit
    // (a DebugAllocator leak here would abort the exit path BEFORE buffered
    // stdout flushes -- output silently lost under redirection).
    var sticky_loaded = false;
    defer if (sticky_loaded) sticky_map.deinit(allocator);
    var sticky_worker_key: ?[32]u8 = null;
    if (sticky_file) |path| {
        if (std.Io.Dir.cwd().access(io, path, .{})) {
            const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 22)) catch |err| {
                log.err("schedule: cannot read --sticky-file '{s}': {}", .{ path, err });
                std.process.exit(1);
            };
            defer allocator.free(data);
            sticky_map = carl.scheduler.decodeStickyMap(allocator, data) catch |err| {
                log.err("schedule: '{s}' is not a valid sticky map: {}", .{ path, err });
                std.process.exit(1);
            };
            sticky_loaded = true;
            if (sticky_session_key) |sk| sticky_worker_key = sticky_map.lookup(sk);
        } else |_| {}
    }

    // Candidate pool: decode every --offer file (decode errors = explicit rc1,
    // never silently dropped — a malformed offer in the pool must be visible).
    const offer_paths = try parseFlagAll(extra_args, "--offer", allocator);
    defer allocator.free(offer_paths);
    if (offer_paths.len == 0) {
        log.err("schedule: at least one --offer <offer.btr> required\n{s}", .{usage});
        std.process.exit(1);
    }
    var offers: std.ArrayList(carl.offer.WorkerOffer) = .empty;
    defer {
        for (offers.items) |*o| o.deinit(allocator);
        offers.deinit(allocator);
    }
    for (offer_paths) |path| {
        const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 20)) catch |err| {
            log.err("schedule: cannot read offer '{s}': {}", .{ path, err });
            std.process.exit(1);
        };
        defer allocator.free(data);
        const o = carl.offer.decodeOffer(allocator, data) catch |err| {
            log.err("schedule: '{s}' is not a valid worker offer: {}", .{ path, err });
            std.process.exit(1);
        };
        try offers.append(allocator, o);
    }

    // Live state per worker: --capacity HEX64=N sets in_flight; --warm HEX64
    // marks warm. Workers with no --capacity entry are unknown-capacity and
    // excluded by the engine (fail closed — never a silent assumption).
    const capacity_args = try parseFlagAll(extra_args, "--capacity", allocator);
    defer allocator.free(capacity_args);
    const warm_args = try parseFlagAll(extra_args, "--warm", allocator);
    defer allocator.free(warm_args);
    // Per-offer state slots (index-aligned with `offers`; null = unknown
    // capacity -> the engine excludes that candidate, fail closed).
    var states = try allocator.alloc(?carl.scheduler.WorkerState, offers.items.len);
    defer allocator.free(states);
    @memset(states, null);
    for (offers.items, 0..) |o, oi| {
        for (capacity_args) |cap| {
            const eq = std.mem.lastIndexOfScalar(u8, cap, '=') orelse continue;
            if (eq != 64) continue;
            var cap_key: [32]u8 = undefined;
            if (!hexToArr(&cap_key, cap[0..64])) continue;
            if (!std.mem.eql(u8, &cap_key, &o.worker_key)) continue;
            const n = std.fmt.parseUnsigned(u64, cap[65..], 10) catch continue;
            var is_warm = false;
            for (warm_args) |w| {
                var wkey: [32]u8 = undefined;
                if (hexToArr(&wkey, w) and std.mem.eql(u8, &wkey, &o.worker_key)) {
                    is_warm = true;
                    break;
                }
            }
            states[oi] = .{
                .worker_key = o.worker_key,
                .in_flight_jobs = n,
                .is_warm = is_warm,
            };
        }
    }

    const request = carl.scheduler.Request{
        .model_digest = model_digest,
        .verification_profile = verification_profile,
        .run_profile_id = run_profile_id,
        .context_used_tokens = context_used,
        .output_reserve = output_reserve,
        .required_tools = tools.items,
        .billing = billing,
        .sticky_session_key = sticky_session_key,
        .sticky_worker_key = sticky_worker_key,
        .queue_class = queue_class,
    };

    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    var cands: std.ArrayList(carl.scheduler.Candidate) = .empty;
    defer cands.deinit(allocator);
    for (offers.items, 0..) |*o, i| {
        try cands.append(allocator, .{ .offer = o, .state = if (states[i]) |*s| s else null });
    }

    var report: ?*carl.scheduler.CapacityReport = null;
    const selection = carl.scheduler.scheduleRequest(allocator, request, cands.items, now, &report) catch |err| switch (err) {
        error.CapacityExhausted => {
            // Structured capacity error: full exclusion breakdown + retry info
            // (never a generic spinner, never "try a different model").
            if (report) |rep| {
                defer {
                    rep.deinit(allocator);
                    allocator.destroy(rep);
                }
                try stdout.print("capacity_exhausted: true\n", .{});
                try stdout.print("total_candidates:   {d}\n", .{rep.total});
                for (rep.excluded) |e| {
                    try stdout.print("excluded:           {s}={d}\n", .{ e.reason.token(), e.count });
                }
                if (rep.retry_after_epoch) |rae| {
                    try stdout.print("retry_after_epoch:  {d}\n", .{rae});
                }
                try stdout.print("all_capacity_only:   {s}\n", .{if (rep.all_model_matches_were_capacity) "true" else "false"});
                try stdout.flush();
                std.process.exit(3);
            }
            log.err("schedule: no admissible worker (no breakdown requested)", .{});
            std.process.exit(3);
        },
        else => |e| return e,
    };

    // Success: record the sticky binding (session -> chosen worker) and
    // persist the map atomically so multi-turn stickiness survives restarts.
    if (sticky_session_key) |sk| {
        if (sticky_file) |path| {
            const updated = try sticky_map.bind(allocator, sk, selection.chosen.worker_key, now);
            if (sticky_loaded) sticky_map.deinit(allocator);
            sticky_map = updated;
            sticky_loaded = true;
            const wire = try carl.scheduler.encodeStickyMap(allocator, sticky_map);
            defer allocator.free(wire);
            try carl.mirror.writeFileAtomic(io, path, wire);
        }
    }

    var wk_hex: [64]u8 = undefined;
    carl.secp.toHex(&selection.chosen.worker_key, &wk_hex);
    const offer_id = try carl.offer.offerId(selection.chosen.*, allocator);
    var oid_hex: [64]u8 = undefined;
    carl.secp.toHex(&offer_id, &oid_hex);
    try stdout.print("scheduled:          true\n", .{});
    try stdout.print("worker_key:         {s}\n", .{&wk_hex});
    try stdout.print("offer_id:           {s}\n", .{&oid_hex});
    try stdout.print("endpoint:           {s}\n", .{selection.chosen.endpoint});
    try stdout.print("is_sticky:          {s}\n", .{if (selection.is_sticky) "true" else "false"});
    try stdout.print("is_warm_preference: {s}\n", .{if (selection.is_warm_preference) "true" else "false"});
    try stdout.print("context_headroom:   {d}\n", .{selection.context_headroom});
    try stdout.print("queue_class:        {s}\n", .{selection.queue_class.token()});
    try stdout.flush();
}

fn hexToArrUnused() void {}

fn parseUnsignedFlag(extra_args: []const [:0]const u8, flag: []const u8, default: u32) u32 {
    const s = parseFlag(extra_args, flag) orelse return default;
    return std.fmt.parseUnsigned(u32, s, 10) catch default;
}

// -------------------------------------------------------------------------
// `carl request-sign` / `quote-sign` / `caps-sign` / `job-status-sign` /
// `receipt-sign` / `cancel-sign` / `grant-sign` / `request-show` -- signed
// request lifecycle (spec S4 "Request"): OpenAI-style request with salted
// prompt commitment (the raw prompt never hits the wire -- only
// SHA256(salt || body_digest)), worker capability discovery, price quotes,
// job status, receipts, explicit cancels, verifier grants, and inspection.
// Every record is BIP-340 self-signed and domain-separated; decoders
// validate fail-closed (tampered bytes fail, blank-stream "completed" fails).
// -------------------------------------------------------------------------

fn reqRequireHex(flag_name: []const u8, s: ?[]const u8) [32]u8 {
    var out: [32]u8 = undefined;
    const v = s orelse {
        log.err("request: --{s} required (64 hex chars)", .{flag_name});
        std.process.exit(1);
    };
    if (!hexToArr(&out, v)) {
        log.err("request: --{s} must be 64 lowercase hex chars", .{flag_name});
        std.process.exit(1);
    }
    return out;
}

fn reqParseSk(io: std.Io, allocator: std.mem.Allocator, extra_args: []const [:0]const u8, what: []const u8) carl.secp.SecretKey {
    if (parseFlag(extra_args, "--sk")) |sk_hex| {
        var key: carl.secp.SecretKey = undefined;
        if (sk_hex.len != 64 or !hexToArr(&key, sk_hex)) {
            log.err("request: {s}: --sk must be 64 lowercase hex chars", .{what});
            std.process.exit(1);
        }
        return key;
    }
    if (parseFlag(extra_args, "--sk-file")) |sk_path| {
        return parseMirrorSk(io, allocator, sk_path) catch {
            log.err("request: {s}: cannot read --sk-file '{s}'", .{ what, sk_path });
            std.process.exit(1);
        };
    }
    log.err("request: {s}: need --sk <64hex> or --sk-file <path>", .{what});
    std.process.exit(1);
}

fn reqWriteOut(io: std.Io, out_path: []const u8, wire: []const u8) !void {
    var file = try std.Io.Dir.cwd().createFile(io, out_path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, wire);
}

fn reqRead(io: std.Io, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1 << 20));
}

fn reqHex32(x: [32]u8, allocator: std.mem.Allocator) ![]u8 {
    var hex: [64]u8 = undefined;
    carl.secp.toHex(&x, &hex);
    return allocator.dupe(u8, &hex);
}

/// `carl request-sign` -- client-side request record. The message text is
/// hashed into body_digest; the caller-supplied 32-byte SALT is mixed in
/// before the commitment hash so the public commitment is high-entropy and
/// unguessable even for short prompts. The raw message never leaves.
fn cmdRequestSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const message = parseFlag(extra_args, "--message") orelse {
        log.err("request-sign: --message required", .{});
        std.process.exit(1);
    };
    const salt = reqRequireHex("salt", parseFlag(extra_args, "--salt"));
    const worker_key = reqRequireHex("worker-key", parseFlag(extra_args, "--worker-key"));
    const model_digest = reqRequireHex("model-digest", parseFlag(extra_args, "--model-digest"));
    var run_profile_id: [32]u8 = [_]u8{0} ** 32; // zero = not pinned
    if (parseFlag(extra_args, "--run-profile-id")) |rp| {
        run_profile_id = reqRequireHex("run-profile-id", rp);
    }
    const deadline_epoch: i64 = blk: {
        const sv = parseFlag(extra_args, "--deadline-at") orelse {
            log.err("request-sign: --deadline-at <epoch> required", .{});
            std.process.exit(1);
        };
        break :blk std.fmt.parseInt(i64, sv, 10) catch {
            log.err("request-sign: --deadline-at must be an integer epoch", .{});
            std.process.exit(1);
        };
    };
    const verification_profile = parseFlag(extra_args, "--verification-profile") orelse "standard";
    const temperature = std.fmt.parseFloat(f64, parseFlag(extra_args, "--temperature") orelse "0.7") catch {
        log.err("request-sign: --temperature must be a number", .{});
        std.process.exit(1);
    };
    const max_tokens = std.fmt.parseUnsigned(u32, parseFlag(extra_args, "--max-tokens") orelse "512", 10) catch {
        log.err("request-sign: --max-tokens must be a number", .{});
        std.process.exit(1);
    };
    const stream = parseFlag(extra_args, "--stream") != null;
    const tool_args = try parseFlagAll(extra_args, "--tool", allocator);
    defer allocator.free(tool_args);
    var tools: std.ArrayList([]const u8) = .empty;
    defer tools.deinit(allocator);
    for (tool_args) |t| {
        var dup = false;
        for (tools.items) |e| {
            if (std.mem.eql(u8, e, t)) dup = true;
        }
        if (!dup) try tools.append(allocator, t);
    }
    const sk = reqParseSk(io, allocator, extra_args, "request-sign");
    const request_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("request-sign: invalid client secret key", .{});
        std.process.exit(1);
    };
    const messages = try allocator.dupe(u8, message);
    var messages_arr = [_][]const u8{messages};
    const body = carl.request.RequestBody{
        .messages = &messages_arr,
        .tools = tools.items,
        .temperature = temperature,
        .max_tokens = max_tokens,
        .stream = stream,
    };
    const body_digest = try carl.request.bodyDigest(body, allocator);
    var req = carl.request.Request{
        .version = carl.request.REQUEST_VERSION,
        .request_key = request_key,
        .worker_key = worker_key,
        .run_profile_id = run_profile_id,
        .model_digest = model_digest,
        .salt = salt,
        .body_digest = body_digest,
        .prompt_commitment = carl.request.promptCommitment(salt, body_digest),
        .verification_profile = verification_profile,
        .deadline_epoch = deadline_epoch,
        .signature = [_]u8{0} ** 64,
    };
    carl.request.validateRequest(req) catch |err| {
        log.err("request-sign: invalid request: {}", .{err});
        std.process.exit(1);
    };
    req.signature = try carl.request.signRequest(req, allocator, sk);
    const wire = try carl.request.encodeRequest(allocator, req);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "request.btr";
    try reqWriteOut(io, out_path, wire);
    const rid = try carl.request.requestId(req, allocator);
    const rid_hex = try reqHex32(rid, allocator);
    defer allocator.free(rid_hex);
    const pc_hex = try reqHex32(req.prompt_commitment, allocator);
    defer allocator.free(pc_hex);
    const bd_hex = try reqHex32(body_digest, allocator);
    defer allocator.free(bd_hex);
    try stdout.print("wrote request to {s} ({d} bytes)\n", .{ out_path, wire.len });
    try stdout.print("request_id:       {s}\n", .{rid_hex});
    try stdout.print("body_digest:      {s}\n", .{bd_hex});
    try stdout.print("prompt_commitment:{s}\n", .{pc_hex});
    try stdout.flush();
}

/// `carl quote-sign` -- worker-side price quote bound to one request.
/// job_id = SHA256(request_id || quote_id) binds every downstream record.
fn cmdQuoteSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const req_path = parseFlag(extra_args, "--request") orelse {
        log.err("quote-sign: --request <request.btr> required", .{});
        std.process.exit(1);
    };
    const data = reqRead(io, allocator, req_path) catch |err| {
        log.err("quote-sign: cannot read '{s}': {}", .{ req_path, err });
        std.process.exit(1);
    };
    defer allocator.free(data);
    var req = carl.request.decodeRequest(allocator, data) catch |err| {
        log.err("quote-sign: '{s}' is not a valid request: {}", .{ req_path, err });
        std.process.exit(1);
    };
    defer req.deinit(allocator);
    if (!try carl.request.verifyRequestSignature(req, allocator)) {
        log.err("quote-sign: '{s}' has a bad request signature", .{req_path});
        std.process.exit(1);
    }
    const request_id = try carl.request.requestId(req, allocator);
    const price = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--price") orelse {
        log.err("quote-sign: --price required", .{});
        std.process.exit(1);
    }, 10) catch {
        log.err("quote-sign: --price must be a number", .{});
        std.process.exit(1);
    };
    const currency = parseFlag(extra_args, "--currency") orelse "free";
    const payout = parseFlag(extra_args, "--payout") orelse "none";
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const expires_at: i64 = blk: {
        if (parseFlag(extra_args, "--expires-at")) |sv| {
            break :blk std.fmt.parseInt(i64, sv, 10) catch {
                log.err("quote-sign: --expires-at must be an integer epoch", .{});
                std.process.exit(1);
            };
        }
        const days = std.fmt.parseUnsigned(u32, parseFlag(extra_args, "--expires-in-days") orelse "1", 10) catch {
            log.err("quote-sign: --expires-in-days must be a number", .{});
            std.process.exit(1);
        };
        break :blk now + @as(i64, @intCast(days)) * 86_400;
    };
    const sk = reqParseSk(io, allocator, extra_args, "quote-sign");
    const worker_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("quote-sign: invalid worker secret key", .{});
        std.process.exit(1);
    };
    if (!std.mem.eql(u8, &worker_key, &req.worker_key)) {
        log.err("quote-sign: signing key does not match the request worker_key", .{});
        std.process.exit(1);
    }
    var q = carl.request.Quote{
        .version = carl.request.QUOTE_VERSION,
        .worker_key = worker_key,
        .request_id = request_id,
        .price = price,
        .currency = currency,
        .payout_address = payout,
        .expires_at = expires_at,
        .signature = [_]u8{0} ** 64,
    };
    carl.request.validateQuote(q) catch |err| {
        log.err("quote-sign: invalid quote: {}", .{err});
        std.process.exit(1);
    };
    q.signature = try carl.request.signQuote(q, allocator, sk);
    const wire = try carl.request.encodeQuote(allocator, q);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "quote.btr";
    try reqWriteOut(io, out_path, wire);
    const qid = try carl.request.quoteId(q, allocator);
    const qid_hex = try reqHex32(qid, allocator);
    defer allocator.free(qid_hex);
    const job_id = carl.request.jobId(request_id, qid);
    const job_hex = try reqHex32(job_id, allocator);
    defer allocator.free(job_hex);
    try stdout.print("wrote quote to {s} ({d} bytes)\n", .{ out_path, wire.len });
    try stdout.print("quote_id: {s}\n", .{qid_hex});
    try stdout.print("job_id:   {s}\n", .{job_hex});
    try stdout.flush();
}

/// `carl caps-sign` -- worker capability discovery record.
fn cmdCapsSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const endpoint = parseFlag(extra_args, "--endpoint") orelse {
        log.err("caps-sign: --endpoint <v3.onion[:port]> required", .{});
        std.process.exit(1);
    };
    if (!carl.onion.isValidV3Endpoint(endpoint)) {
        log.err("caps-sign: '{s}' is not a valid v3 onion endpoint", .{endpoint});
        std.process.exit(1);
    }
    const run_profile_id = reqRequireHex("run-profile-id", parseFlag(extra_args, "--run-profile-id"));
    const model_digest = reqRequireHex("model-digest", parseFlag(extra_args, "--model-digest"));
    const tool_args = try parseFlagAll(extra_args, "--tool", allocator);
    defer allocator.free(tool_args);
    var tools: std.ArrayList([]const u8) = .empty;
    defer tools.deinit(allocator);
    for (tool_args) |t| {
        var dup = false;
        for (tools.items) |e| {
            if (std.mem.eql(u8, e, t)) dup = true;
        }
        if (!dup) try tools.append(allocator, t);
    }
    const context_limit = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--context-limit") orelse {
        log.err("caps-sign: --context-limit required", .{});
        std.process.exit(1);
    }, 10) catch {
        log.err("caps-sign: --context-limit must be a number", .{});
        std.process.exit(1);
    };
    const concurrency = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--concurrency") orelse "1", 10) catch {
        log.err("caps-sign: --concurrency must be a number", .{});
        std.process.exit(1);
    };
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const days = std.fmt.parseUnsigned(u32, parseFlag(extra_args, "--expires-in-days") orelse "7", 10) catch {
        log.err("caps-sign: --expires-in-days must be a number", .{});
        std.process.exit(1);
    };
    const sk = reqParseSk(io, allocator, extra_args, "caps-sign");
    const worker_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("caps-sign: invalid worker secret key", .{});
        std.process.exit(1);
    };
    var c = carl.request.Caps{
        .version = carl.request.CAPS_VERSION,
        .worker_key = worker_key,
        .endpoint = endpoint,
        .run_profile_id = run_profile_id,
        .model_digest = model_digest,
        .tools = try tools.toOwnedSlice(allocator),
        .context_limit = context_limit,
        .concurrency = concurrency,
        .expires_at = now + @as(i64, @intCast(days)) * 86_400,
        .signature = [_]u8{0} ** 64,
    };
    carl.request.validateCaps(c) catch |err| {
        log.err("caps-sign: invalid caps: {}", .{err});
        std.process.exit(1);
    };
    c.signature = try carl.request.signCaps(c, allocator, sk);
    const wire = try carl.request.encodeCaps(allocator, c);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "caps.btr";
    try reqWriteOut(io, out_path, wire);
    const wk_hex = try keyHex(c.worker_key, allocator);
    defer allocator.free(wk_hex);
    try stdout.print("wrote caps to {s} ({d} bytes)\n", .{ out_path, wire.len });
    try stdout.print("worker_key: {s}\n", .{wk_hex});
    try stdout.print("endpoint:   {s}\n", .{c.endpoint});
    try stdout.flush();
}

/// `carl job-status-sign` -- worker-side job status update.
fn cmdJobStatusSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const job_id = reqRequireHex("job-id", parseFlag(extra_args, "--job-id"));
    const state = parseFlag(extra_args, "--state") orelse "queued";
    const progress = std.fmt.parseUnsigned(u8, parseFlag(extra_args, "--progress") orelse "0", 10) catch {
        log.err("job-status-sign: --progress must be a number", .{});
        std.process.exit(1);
    };
    const detail = parseFlag(extra_args, "--detail") orelse "";
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const sk = reqParseSk(io, allocator, extra_args, "job-status-sign");
    const worker_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("job-status-sign: invalid worker secret key", .{});
        std.process.exit(1);
    };
    var st = carl.request.JobStatus{
        .version = carl.request.STATUS_VERSION,
        .worker_key = worker_key,
        .job_id = job_id,
        .state = state,
        .progress = progress,
        .detail = try allocator.dupe(u8, detail),
        .updated_at = now,
        .signature = [_]u8{0} ** 64,
    };
    carl.request.validateStatus(st) catch |err| {
        log.err("job-status-sign: invalid status ({s}): {}", .{ state, err });
        std.process.exit(1);
    };
    st.signature = try carl.request.signStatus(st, allocator, sk);
    const wire = try carl.request.encodeStatus(allocator, st);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "status.btr";
    try reqWriteOut(io, out_path, wire);
    try stdout.print("wrote status to {s} (state={s} progress={d})\n", .{ out_path, state, progress });
    try stdout.flush();
}

/// `carl receipt-sign` -- worker-side completion receipt with output digest.
fn cmdReceiptSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const job_id = reqRequireHex("job-id", parseFlag(extra_args, "--job-id"));
    const output_digest = reqRequireHex("output-digest", parseFlag(extra_args, "--output-digest"));
    const output_length = std.fmt.parseUnsigned(u64, parseFlag(extra_args, "--output-length") orelse {
        log.err("receipt-sign: --output-length required", .{});
        std.process.exit(1);
    }, 10) catch {
        log.err("receipt-sign: --output-length must be a number", .{});
        std.process.exit(1);
    };
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const sk = reqParseSk(io, allocator, extra_args, "receipt-sign");
    const worker_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("receipt-sign: invalid worker secret key", .{});
        std.process.exit(1);
    };
    var r = carl.request.Receipt{
        .version = carl.request.RECEIPT_VERSION,
        .worker_key = worker_key,
        .job_id = job_id,
        .output_digest = output_digest,
        .output_length = output_length,
        .completed_at = now,
        .signature = [_]u8{0} ** 64,
    };
    carl.request.validateReceipt(r) catch |err| {
        log.err("receipt-sign: invalid receipt: {}", .{err});
        std.process.exit(1);
    };
    r.signature = try carl.request.signReceipt(r, allocator, sk);
    const wire = try carl.request.encodeReceipt(allocator, r);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "receipt.btr";
    try reqWriteOut(io, out_path, wire);
    const rh = try reqHex32(r.output_digest, allocator);
    defer allocator.free(rh);
    try stdout.print("wrote receipt to {s}\n", .{out_path});
    try stdout.print("output_digest: {s}\n", .{rh});
    try stdout.flush();
}

/// `carl cancel-sign` -- explicit terminal cancellation.
fn cmdCancelSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const job_id = reqRequireHex("job-id", parseFlag(extra_args, "--job-id"));
    const request_key = reqRequireHex("request-key", parseFlag(extra_args, "--request-key"));
    const reason = parseFlag(extra_args, "--reason") orelse "user";
    if (!carl.request.isValidReason(reason)) {
        log.err("cancel-sign: --reason must be one of user|timeout|error|replaced", .{});
        std.process.exit(1);
    }
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const sk = reqParseSk(io, allocator, extra_args, "cancel-sign");
    const signer_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("cancel-sign: invalid secret key", .{});
        std.process.exit(1);
    };
    var c = carl.request.Cancel{
        .version = carl.request.CANCEL_VERSION,
        .request_key = request_key,
        .worker_key = signer_key,
        .job_id = job_id,
        .reason = reason,
        .requested_at = now,
        .signature = [_]u8{0} ** 64,
    };
    carl.request.validateCancel(c) catch |err| {
        log.err("cancel-sign: invalid cancel: {}", .{err});
        std.process.exit(1);
    };
    c.signature = try carl.request.signCancel(c, allocator, sk);
    const wire = try carl.request.encodeCancel(allocator, c);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "cancel.btr";
    try reqWriteOut(io, out_path, wire);
    try stdout.print("wrote cancel to {s} (reason={s})\n", .{ out_path, reason });
    try stdout.flush();
}

/// `carl grant-sign` -- issue a verifier grant for a job's prompt material.
fn cmdGrantSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const job_id = reqRequireHex("job-id", parseFlag(extra_args, "--job-id"));
    const salt = reqRequireHex("salt", parseFlag(extra_args, "--salt"));
    const body_digest = reqRequireHex("body-digest", parseFlag(extra_args, "--body-digest"));
    const verifier_key = reqRequireHex("verifier-key", parseFlag(extra_args, "--verifier-key"));
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    const days = std.fmt.parseUnsigned(u32, parseFlag(extra_args, "--expires-in-days") orelse "30", 10) catch {
        log.err("grant-sign: --expires-in-days must be a number", .{});
        std.process.exit(1);
    };
    const sk = reqParseSk(io, allocator, extra_args, "grant-sign");
    const issuer_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("grant-sign: invalid issuer secret key", .{});
        std.process.exit(1);
    };
    var g = carl.request.Grant{
        .version = carl.request.GRANT_VERSION,
        .issuer_key = issuer_key,
        .verifier_key = verifier_key,
        .job_id = job_id,
        .salt = salt,
        .body_digest = body_digest,
        .expires_at = now + @as(i64, @intCast(days)) * 86_400,
        .signature = [_]u8{0} ** 64,
    };
    carl.request.validateGrant(g) catch |err| {
        log.err("grant-sign: invalid grant: {}", .{err});
        std.process.exit(1);
    };
    g.signature = try carl.request.signGrant(g, allocator, sk);
    const wire = try carl.request.encodeGrant(allocator, g);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "grant.btr";
    try reqWriteOut(io, out_path, wire);
    try stdout.print("wrote grant to {s}\n", .{out_path});
    try stdout.flush();
}

/// `carl replay-sign` — mint a signed replay record (verifier re-run
/// evidence for the replay-verified badge). Self-signed: the verifier key
/// IS the record's signer key (same convention as worker offers).
fn cmdReplaySign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const job_id = reqRequireHex("job-id", parseFlag(extra_args, "--job-id"));
    const profile_digest = reqRequireHex("profile-digest", parseFlag(extra_args, "--profile-digest"));
    const model_digest = reqRequireHex("model-digest", parseFlag(extra_args, "--model-digest"));
    const output_digest = reqRequireHex("output-digest", parseFlag(extra_args, "--output-digest"));
    const output_length: u64 = blk: {
        const s = parseFlag(extra_args, "--output-length") orelse {
            log.err("replay-sign: --output-length required\n{s}", .{"usage: carl replay-sign --job-id HEX64 --profile-digest HEX64 --model-digest HEX64 --output-digest HEX64 --output-length N [--backend TOK] [--contract TOK] [--status ok|disputed|unavailable] [--at UNIX] [--sk HEX|--sk-file P] [--out replay.btr]"});
            std.process.exit(1);
        };
        break :blk std.fmt.parseUnsigned(u64, s, 10) catch {
            log.err("replay-sign: --output-length must be a number", .{});
            std.process.exit(1);
        };
    };
    const backend = parseFlag(extra_args, "--backend") orelse "cli";
    const contract = parseFlag(extra_args, "--contract") orelse carl.badges.CONTRACT_DETERMINISTIC;
    const status = parseFlag(extra_args, "--status") orelse "ok";
    if (!carl.badges.isValidStatus(status)) {
        log.err("replay-sign: --status must be ok|disputed|unavailable", .{});
        std.process.exit(1);
    }
    const at: i64 = if (parseFlag(extra_args, "--at")) |s|
        std.fmt.parseInt(i64, s, 10) catch {
            log.err("replay-sign: --at must be an integer epoch", .{});
            std.process.exit(1);
        }
    else
        @intCast(std.Io.Clock.real.now(io).toSeconds());

    const sk = reqParseSk(io, allocator, extra_args, "replay-sign");
    var r = carl.badges.ReplayRecord{
        .version = carl.badges.REPLAY_VERSION,
        .verifier_key = [_]u8{0} ** 32, // filled below from sk
        .job_id = job_id,
        .profile_digest = profile_digest,
        .model_digest = model_digest,
        .output_digest = output_digest,
        .output_length = output_length,
        .backend_token = backend,
        .comparison_contract = contract,
        .status_token = status,
        .replayed_at = at,
        .signature = [_]u8{0} ** 64,
    };
    r.verifier_key = carl.secp.publicKeyFromSecret(sk) catch {
        log.err("replay-sign: invalid verifier secret key", .{});
        std.process.exit(1);
    };
    carl.badges.validateReplay(r) catch |err| {
        log.err("replay-sign: invalid replay record: {}", .{err});
        std.process.exit(1);
    };
    r.signature = try carl.badges.signReplay(r, allocator, sk);
    const wire = try carl.badges.canonicalBytes(allocator, r);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "replay.btr";
    try reqWriteOut(io, out_path, wire);
    try stdout.print("wrote replay record to {s} (verifier_key={s}, status={s})\n", .{ out_path, try reqHex32(r.verifier_key, allocator), status });
    try stdout.flush();
}

/// `carl replay-show <replay.btr>` — decode + structural validation +
/// signature verification; prints the record and its verifier key.
/// rc 1 on any decode/validation/signature failure (fail closed).
fn cmdReplayShow(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    if (extra_args.len < 1) {
        log.err("usage: carl replay-show <replay.btr>", .{});
        std.process.exit(1);
    }
    const path = extra_args[0];
    const data = reqRead(io, allocator, path) catch |err| {
        log.err("replay-show: cannot read '{s}': {}", .{ path, err });
        std.process.exit(1);
    };
    defer allocator.free(data);
    var r = carl.badges.decodeReplay(allocator, data) catch |err| {
        log.err("replay-show: bad replay record: {}", .{err});
        std.process.exit(1);
    };
    defer r.deinit(allocator);
    const sig_ok = carl.badges.verifyReplaySignature(r, allocator) catch |err| {
        log.err("replay-show: signature check failed: {}", .{err});
        std.process.exit(1);
    };
    try stdout.print(
        "replay record {s}\n" ++
            "  version:   {d}\n" ++
            "  verifier:  {s} (sig {s})\n" ++
            "  job_id:    {s}\n" ++
            "  profile:   {s}\n" ++
            "  model:     {s}\n" ++
            "  output:    {s} ({d} bytes)\n" ++
            "  backend:   {s}\n" ++
            "  contract:  {s}\n" ++
            "  status:    {s}\n" ++
            "  replayed:  {d}\n",
        .{
            path,
            r.version,
            try reqHex32(r.verifier_key, allocator),
            if (sig_ok) "valid" else "INVALID",
            try reqHex32(r.job_id, allocator),
            try reqHex32(r.profile_digest, allocator),
            try reqHex32(r.model_digest, allocator),
            try reqHex32(r.output_digest, allocator),
            r.output_length,
            r.backend_token,
            r.comparison_contract,
            r.status_token,
            r.replayed_at,
        },
    );
    try stdout.flush();
    if (!sig_ok) std.process.exit(1);
}

/// `carl request-show <file.btr>` -- decode + verify + print ANY lifecycle
/// record, dispatching on its domain tag.
fn cmdRequestShow(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    if (extra_args.len < 1) {
        log.err("usage: carl request-show <request|quote|caps|status|receipt|cancel|grant>.btr", .{});
        std.process.exit(1);
    }
    const path = extra_args[0];
    const data = reqRead(io, allocator, path) catch |err| {
        log.err("request-show: cannot read '{s}': {}", .{ path, err });
        std.process.exit(1);
    };
    defer allocator.free(data);
    const idx: usize = if (std.mem.indexOf(u8, data, "carl/request/v1") != null) 0 else if (std.mem.indexOf(u8, data, "carl/quote/v1") != null) 1 else if (std.mem.indexOf(u8, data, "carl/status/v1") != null) 2 else if (std.mem.indexOf(u8, data, "carl/receipt/v1") != null) 3 else if (std.mem.indexOf(u8, data, "carl/cancel/v1") != null) 4 else if (std.mem.indexOf(u8, data, "carl/caps/v1") != null) 5 else if (std.mem.indexOf(u8, data, "carl/grant/v1") != null) 6 else {
        log.err("request-show: '{s}' carries no known domain tag", .{path});
        std.process.exit(1);
    };
    var rc: u8 = 0;
    switch (idx) {
        0 => {
            var req = carl.request.decodeRequest(allocator, data) catch |err| {
                log.err("request-show: bad request record: {}", .{err});
                std.process.exit(1);
            };
            defer req.deinit(allocator);
            const ok = try carl.request.verifyRequestSignature(req, allocator);
            const rid = try carl.request.requestId(req, allocator);
            const rid_hex = try reqHex32(rid, allocator);
            defer allocator.free(rid_hex);
            const pc_hex = try reqHex32(req.prompt_commitment, allocator);
            defer allocator.free(pc_hex);
            const bd_hex = try reqHex32(req.body_digest, allocator);
            defer allocator.free(bd_hex);
            const rk_hex = try keyHex(req.request_key, allocator);
            defer allocator.free(rk_hex);
            try stdout.print("type:     request\nvalid:    {s}\nrequest_id:{s}\nprompt_commitment:{s}\nbody_digest:{s}\nrequest_key:{s}\nverification_profile:{s}\ndeadline:{d}\n", .{
                if (ok) "yes" else "no", rid_hex, pc_hex, bd_hex, rk_hex, req.verification_profile, req.deadline_epoch,
            });
            if (!ok) rc = 1;
        },
        1 => {
            var q = carl.request.decodeQuote(allocator, data) catch |err| {
                log.err("request-show: bad quote record: {}", .{err});
                std.process.exit(1);
            };
            defer q.deinit(allocator);
            const ok = try carl.request.verifyQuoteSignature(q, allocator);
            const qid = try carl.request.quoteId(q, allocator);
            const qid_hex = try reqHex32(qid, allocator);
            defer allocator.free(qid_hex);
            const job_id = carl.request.jobId(q.request_id, qid);
            const job_hex = try reqHex32(job_id, allocator);
            defer allocator.free(job_hex);
            const riq_hex = try reqHex32(q.request_id, allocator);
            defer allocator.free(riq_hex);
            try stdout.print("type:     quote\nvalid:    {s}\nquote_id: {s}\nrequest_id:{s}\njob_id:   {s}\nprice:    {d} {s}\nexpires_at:{d}\n", .{
                if (ok) "yes" else "no", qid_hex, riq_hex, job_hex, q.price, q.currency, q.expires_at,
            });
            if (!ok) rc = 1;
        },
        2 => {
            var st = carl.request.decodeStatus(allocator, data) catch |err| {
                log.err("request-show: bad status record: {}", .{err});
                std.process.exit(1);
            };
            defer st.deinit(allocator);
            const ok = try carl.request.verifyStatusSignature(st, allocator);
            const jid_hex = try reqHex32(st.job_id, allocator);
            defer allocator.free(jid_hex);
            const wk_hex = try keyHex(st.worker_key, allocator);
            defer allocator.free(wk_hex);
            try stdout.print("type:     status\nvalid:    {s}\njob_id:   {s}\nstate:    {s}\nprogress: {d}\ndetail:    {s}\nworker_key:{s}\nupdated_at:{d}\n", .{
                if (ok) "yes" else "no", jid_hex, st.state, st.progress, st.detail, wk_hex, st.updated_at,
            });
            if (!ok) rc = 1;
        },
        3 => {
            var r = carl.request.decodeReceipt(allocator, data) catch |err| {
                log.err("request-show: bad receipt record: {}", .{err});
                std.process.exit(1);
            };
            defer r.deinit(allocator);
            const ok = try carl.request.verifyReceiptSignature(r, allocator);
            const jid_hex = try reqHex32(r.job_id, allocator);
            defer allocator.free(jid_hex);
            const od_hex = try reqHex32(r.output_digest, allocator);
            defer allocator.free(od_hex);
            try stdout.print("type:     receipt\nvalid:    {s}\njob_id:       {s}\noutput_digest:{s}\noutput_length:{d}\ncompleted_at: {d}\n", .{
                if (ok) "yes" else "no", jid_hex, od_hex, r.output_length, r.completed_at,
            });
            if (!ok) rc = 1;
        },
        4 => {
            var c = carl.request.decodeCancel(allocator, data) catch |err| {
                log.err("request-show: bad cancel record: {}", .{err});
                std.process.exit(1);
            };
            defer c.deinit(allocator);
            const ok = try carl.request.verifyCancelSignature(c, allocator);
            const jid_hex = try reqHex32(c.job_id, allocator);
            defer allocator.free(jid_hex);
            try stdout.print("type:     cancel\nvalid:    {s}\njob_id:      {s}\nreason:      {s}\nrequested_at:{d}\n", .{
                if (ok) "yes" else "no", jid_hex, c.reason, c.requested_at,
            });
            if (!ok) rc = 1;
        },
        5 => {
            var c = carl.request.decodeCaps(allocator, data) catch |err| {
                log.err("request-show: bad caps record: {}", .{err});
                std.process.exit(1);
            };
            defer c.deinit(allocator);
            const ok = try carl.request.verifyCapsSignature(c, allocator);
            const rp_hex = try reqHex32(c.run_profile_id, allocator);
            defer allocator.free(rp_hex);
            const md_hex = try reqHex32(c.model_digest, allocator);
            defer allocator.free(md_hex);
            try stdout.print("type:     caps\nvalid:    {s}\nendpoint:  {s}\nrun_profile_id:{s}\nmodel_digest:{s}\ntools:      {d}\ncontext_limit:{d}\nconcurrency:{d}\nexpires_at: {d}\n", .{
                if (ok) "yes" else "no", c.endpoint, rp_hex, md_hex, c.tools.len, c.context_limit, c.concurrency, c.expires_at,
            });
            if (!ok) rc = 1;
        },
        6 => {
            var g = carl.request.decodeGrant(allocator, data) catch |err| {
                log.err("request-show: bad grant record: {}", .{err});
                std.process.exit(1);
            };
            defer g.deinit(allocator);
            const ok = try carl.request.verifyGrantSignature(g, allocator);
            const jid_hex = try reqHex32(g.job_id, allocator);
            defer allocator.free(jid_hex);
            const vk_hex = try keyHex(g.verifier_key, allocator);
            defer allocator.free(vk_hex);
            const salt_hex = try reqHex32(g.salt, allocator);
            defer allocator.free(salt_hex);
            try stdout.print("type:     grant\nvalid:    {s}\njob_id:      {s}\nverifier_key:{s}\nsalt:        {s}\nexpires_at:  {d}\n", .{
                if (ok) "yes" else "no", jid_hex, vk_hex, salt_hex, g.expires_at,
            });
            if (!ok) rc = 1;
        },
        else => unreachable, // idx bounded 0..6 above
    }
    try stdout.flush();
    if (rc != 0) std.process.exit(rc);
}

// ---------------------------------------------------------------------------
// P4I — Pay4VerifiableInference commit/reveal interop (Stage 3 line 47).
// Worker-side signing (p4i-commit-sign / p4i-reveal-sign), verifier-side
// round receipt minting + verification (p4i-round / p4i-round-verify), and
// envelope verification (p4i-verify). Cross-language interop is pinned by
// scripts/p4i_e2e.sh against scripts/p4i_ref.py (independent python impl).
// ---------------------------------------------------------------------------

fn p4iDie(comptime fmt: []const u8, args: anytype) noreturn {
    log.err("p4i: " ++ fmt, args);
    std.process.exit(1);
}

fn p4iHex32(flag: []const u8, s: ?[]const u8) [32]u8 {
    var out: [32]u8 = undefined;
    const v = s orelse p4iDie("--{s} required", .{flag});
    if (v.len != 64 or !hexToArr(&out, v)) p4iDie("--{s} must be 64 lowercase hex chars", .{flag});
    return out;
}

fn p4iHex64(flag: []const u8, s: ?[]const u8) [64]u8 {
    var out: [64]u8 = undefined;
    const v = s orelse p4iDie("--{s} required", .{flag});
    if (v.len != 128) p4iDie("--{s} must be 128 lowercase hex chars", .{flag});
    var i: usize = 0;
    while (i + 1 < v.len) : (i += 2) {
        const hi: u4 = switch (v[i]) {
            '0'...'9' => @intCast(v[i] - '0'),
            'a'...'f' => 10 + @as(u4, @intCast(v[i] - 'a')),
            else => p4iDie("--{s} must be 128 lowercase hex chars", .{flag}),
        };
        const lo: u4 = switch (v[i + 1]) {
            '0'...'9' => @intCast(v[i + 1] - '0'),
            'a'...'f' => 10 + @as(u4, @intCast(v[i + 1] - 'a')),
            else => p4iDie("--{s} must be 128 lowercase hex chars", .{flag}),
        };
        out[i / 2] = (@as(u8, hi) << 4) | @as(u8, lo);
    }
    return out;
}

fn p4iNum(flag: []const u8, s: ?[]const u8, default: ?u64) u64 {
    const v = s orelse return default orelse p4iDie("--{s} required", .{flag});
    return std.fmt.parseUnsigned(u64, v, 10) catch p4iDie("--{s} must be a decimal integer", .{flag});
}

fn p4iJsonStr(v: carl.json.Value, what: []const u8) []const u8 {
    return v.asString() orelse p4iDie("{s} json missing string field", .{what});
}

fn p4iJsonHex32(v: carl.json.Value, what: []const u8, key: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    const s = p4iJsonStr(v.get(key) orelse p4iDie("{s} json missing field '{s}'", .{ what, key }), what);
    if (s.len != 64 or !hexToArr(&out, s)) p4iDie("{s} json field '{s}' is not 64 lowercase hex", .{ what, key });
    return out;
}

fn p4iJsonHex64(v: carl.json.Value, what: []const u8, key: []const u8) [64]u8 {
    var out: [64]u8 = undefined;
    const s = p4iJsonStr(v.get(key) orelse p4iDie("{s} json missing field '{s}'", .{ what, key }), what);
    if (s.len != 128) p4iDie("{s} json field '{s}' is not 128 lowercase hex", .{ what, key });
    var i: usize = 0;
    while (i + 1 < s.len) : (i += 2) {
        const hi: u4 = switch (s[i]) {
            '0'...'9' => @intCast(s[i] - '0'),
            'a'...'f' => 10 + @as(u4, @intCast(s[i] - 'a')),
            else => p4iDie("{s} json field '{s}' is not 128 lowercase hex", .{ what, key }),
        };
        const lo: u4 = switch (s[i + 1]) {
            '0'...'9' => @intCast(s[i + 1] - '0'),
            'a'...'f' => 10 + @as(u4, @intCast(s[i + 1] - 'a')),
            else => p4iDie("{s} json field '{s}' is not 128 lowercase hex", .{ what, key }),
        };
        out[i / 2] = (@as(u8, hi) << 4) | @as(u8, lo);
    }
    return out;
}

fn p4iJsonU64(v: carl.json.Value, what: []const u8, key: []const u8) u64 {
    const t = v.get(key) orelse p4iDie("{s} json missing field '{s}'", .{ what, key });
    const text = t.asNumberText() orelse p4iDie("{s} json field '{s}' is not an integer", .{ what, key });
    return std.fmt.parseUnsigned(u64, text, 10) catch p4iDie("{s} json field '{s}' is not an integer", .{ what, key });
}

fn p4iReadJson(io: std.Io, allocator: std.mem.Allocator, path: []const u8, what: []const u8) carl.json.Value {
    const data = reqRead(io, allocator, path) catch |err| p4iDie("cannot read {s} '{s}': {}", .{ what, path, err });
    return carl.json.parse(allocator, data) catch p4iDie("{s} '{s}' is not valid JSON", .{ what, path });
}

/// `carl p4i-commit-sign` — worker-side signed commit envelope (p4i/v2).
/// Computes salt = deriveSalt(job_id, pk, entropy) and commitment =
/// SHA256("p4i/v2/commit|" || job_id || pk || salt || out_sha || lp_root),
/// signs the canonical commit body with BIP-340 (aux = zeros), writes JSON.
fn cmdP4iCommitSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const sk = reqParseSk(io, allocator, extra_args, "p4i-commit-sign");
    const pk = carl.secp.publicKeyFromSecret(sk) catch p4iDie("invalid --sk", .{});
    const job_id = parseFlag(extra_args, "--job-id") orelse p4iDie("--job-id required", .{});
    _ = carl.p4i.validateJobId(job_id) catch p4iDie("invalid --job-id", .{});
    const out_sha = p4iHex32("output-sha256", parseFlag(extra_args, "--output-sha256"));
    const lp_root = p4iHex32("logprob-root", parseFlag(extra_args, "--logprob-root"));
    const bond = p4iNum("bond", parseFlag(extra_args, "--bond"), 1);
    const height = p4iNum("height", parseFlag(extra_args, "--height"), 850000);

    var salt: [32]u8 = undefined;
    if (parseFlag(extra_args, "--salt")) |s| {
        if (s.len != 64 or !hexToArr(&salt, s)) p4iDie("--salt must be 64 lowercase hex chars", .{});
    } else {
        var entropy: [32]u8 = undefined;
        if (parseFlag(extra_args, "--entropy")) |s| {
            if (s.len != 64 or !hexToArr(&entropy, s)) p4iDie("--entropy must be 64 lowercase hex chars", .{});
        } else io.random(&entropy);
        salt = carl.p4i.deriveSalt(job_id, pk, entropy) catch p4iDie("deriveSalt failed", .{});
    }
    const commitment = carl.p4i.computeCommitment(job_id, pk, salt, out_sha, lp_root) catch p4iDie("computeCommitment failed", .{});

    const sc = carl.p4i.signCommitEnvelope(
        sk,
        .{ .job_id = job_id, .pubkey = pk, .commitment = commitment, .bond_sats = bond, .block_height = height },
        allocator,
        carl.secp.aux_zero,
    ) catch p4iDie("commit signing failed", .{});
    const wire = try carl.p4i.renderCommitEnvelope(allocator, sc, salt);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "p4i-commit.json";
    try reqWriteOut(io, out_path, wire);

    var cm_buf: [64]u8 = undefined;
    carl.p4i.bytesToHex(&commitment, &cm_buf);
    var salt_buf: [64]u8 = undefined;
    carl.p4i.bytesToHex(&salt, &salt_buf);
    try stdout.print("job_id: {s}\n", .{job_id});
    try stdout.print("commitment: {s}\n", .{&cm_buf});
    try stdout.print("salt: {s}\n", .{&salt_buf});
    try stdout.print("wrote {s}\n", .{out_path});
    try stdout.flush();
}

/// `carl p4i-reveal-sign` — worker-side signed reveal envelope (p4i/v2).
/// Reads the signed commit JSON (--commit-in) for job_id/pubkey/salt, takes
/// the output material from flags, signs the canonical reveal body.
fn cmdP4iRevealSign(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const sk = reqParseSk(io, allocator, extra_args, "p4i-reveal-sign");
    const pk = carl.secp.publicKeyFromSecret(sk) catch p4iDie("invalid --sk", .{});
    const commit_path = parseFlag(extra_args, "--commit-in") orelse p4iDie("--commit-in required", .{});
    const cv = p4iReadJson(io, allocator, commit_path, "commit");
    const job_id = p4iJsonStr(cv.get("job_id") orelse p4iDie("commit json missing job_id", .{}), "commit");
    const commit_pk = p4iJsonHex32(cv, "commit", "pubkey");
    if (!std.mem.eql(u8, &commit_pk, &pk)) p4iDie("commit pubkey does not match --sk (wrong worker key?)", .{});
    const salt = p4iJsonHex32(cv, "commit", "salt");
    const out_sha = p4iHex32("output-sha256", parseFlag(extra_args, "--output-sha256"));
    const lp_root = p4iHex32("logprob-root", parseFlag(extra_args, "--logprob-root"));
    const height = p4iNum("height", parseFlag(extra_args, "--height"), 850010);

    const sr = carl.p4i.signRevealEnvelope(
        sk,
        .{ .job_id = job_id, .pubkey = pk, .salt = salt, .output_sha256 = out_sha, .logprob_root = lp_root, .block_height = height },
        allocator,
        carl.secp.aux_zero,
    ) catch p4iDie("reveal signing failed", .{});
    const wire = try carl.p4i.renderRevealEnvelope(allocator, sr);
    defer allocator.free(wire);
    const out_path = parseFlag(extra_args, "--out") orelse "p4i-reveal.json";
    try reqWriteOut(io, out_path, wire);

    var out_buf: [64]u8 = undefined;
    carl.p4i.bytesToHex(&out_sha, &out_buf);
    try stdout.print("job_id: {s}\n", .{job_id});
    try stdout.print("output_sha256: {s}\n", .{&out_buf});
    try stdout.print("wrote {s}\n", .{out_path});
    try stdout.flush();
}

/// `carl p4i-round` — verifier-side round receipt. Reads a signed commit and
/// reveal envelope (possibly produced by DIFFERENT implementations), evaluates
/// both (signatures + commitment binding), mints the signed round record
/// (receipt_sha256 over the canonical body), self-verifies, writes JSON.
/// The verifier never sees worker secret keys.
fn cmdP4iRound(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const commit_path = parseFlag(extra_args, "--commit-in") orelse p4iDie("--commit-in required", .{});
    const reveal_path = parseFlag(extra_args, "--reveal-in") orelse p4iDie("--reveal-in required", .{});
    const model = parseFlag(extra_args, "--model") orelse p4iDie("--model required", .{});
    const output_len = p4iNum("output-length", parseFlag(extra_args, "--output-length"), null);
    const lp_count = p4iNum("logprob-count", parseFlag(extra_args, "--logprob-count"), null);

    const commit_text = reqRead(io, allocator, commit_path) catch |err| p4iDie("cannot read '{s}': {}", .{ commit_path, err });
    const reveal_text = reqRead(io, allocator, reveal_path) catch |err| p4iDie("cannot read '{s}': {}", .{ reveal_path, err });
    const cv = carl.json.parse(allocator, commit_text) catch p4iDie("commit '{s}' is not valid JSON", .{commit_path});
    const rv = carl.json.parse(allocator, reveal_text) catch p4iDie("reveal '{s}' is not valid JSON", .{reveal_path});

    const job_id = p4iJsonStr(cv.get("job_id") orelse p4iDie("commit json missing job_id", .{}), "commit");
    const r_job_id = p4iJsonStr(rv.get("job_id") orelse p4iDie("reveal json missing job_id", .{}), "reveal");
    if (!std.mem.eql(u8, job_id, r_job_id)) p4iDie("commit/reveal job_id mismatch ({s} vs {s})", .{ job_id, r_job_id });
    const worker_pk = p4iJsonHex32(cv, "commit", "pubkey");
    const r_pk = p4iJsonHex32(rv, "reveal", "pubkey");
    if (!std.mem.eql(u8, &worker_pk, &r_pk)) p4iDie("commit/reveal pubkey mismatch (different workers)", .{});
    const commitment = p4iJsonHex32(cv, "commit", "commitment");
    const bond_sats = p4iJsonU64(cv, "commit", "bond_sats");
    const commit_height = p4iJsonU64(cv, "commit", "block_height");
    const commit_sig = p4iJsonHex64(cv, "commit", "signature");
    const salt = p4iJsonHex32(rv, "reveal", "salt");
    const out_sha = p4iJsonHex32(rv, "reveal", "output_sha256");
    const lp_root = p4iJsonHex32(rv, "reveal", "logprob_root");
    const reveal_height = p4iJsonU64(rv, "reveal", "block_height");
    const reveal_sig = p4iJsonHex64(rv, "reveal", "signature");

    // Evaluate in the SAME order verifyRoundRecord uses (commitment binding
    // first, then envelope signatures) so the mint-time verdict and the
    // verify-time verdict can never disagree on a double failure.
    var verdict: carl.p4i.RoundVerdict = .matched;
    const opens = carl.p4i.checkRevealOpensCommitment(job_id, worker_pk, commitment, salt, out_sha, lp_root) catch p4iDie("commitment recompute failed", .{});
    if (!opens) {
        verdict = .commitment_mismatch;
    } else {
        const vc = carl.p4i.verifyCommitEnvelope(allocator, commit_text);
        if (vc.reason != .ok) {
            verdict = if (vc.reason == .bad_signature) .bad_commit_signature else .malformed;
        } else {
            const vr = carl.p4i.verifyRevealEnvelope(allocator, reveal_text);
            if (vr.reason != .ok) {
                verdict = if (vr.reason == .bad_signature) .bad_reveal_signature else .malformed;
            }
        }
    }

    const rec: carl.p4i.RoundRecord = .{
        .protocol = carl.p4i.protocol_version,
        .job_id = job_id,
        .model = model,
        .worker_pk = worker_pk,
        .commitment = commitment,
        .salt = salt,
        .output_sha256 = out_sha,
        .logprob_root = lp_root,
        .output_len = output_len,
        .logprob_count = lp_count,
        .bond_sats = bond_sats,
        .commit_height = commit_height,
        .reveal_height = reveal_height,
        .commit_sig = commit_sig,
        .reveal_sig = reveal_sig,
        .verdict = @tagName(verdict),
        .receipt_sha256 = [_]u8{0} ** 32,
    };
    const wire = try carl.p4i.renderRoundRecord(allocator, rec);
    defer allocator.free(wire);

    // Self-check: the minted record must re-verify to the same verdict.
    const recheck = carl.p4i.verifyRoundRecord(allocator, wire);
    if (recheck != verdict) p4iDie("internal inconsistency: minted verdict {s} but re-verify says {s}", .{ @tagName(verdict), @tagName(recheck) });

    const out_path = parseFlag(extra_args, "--out") orelse "p4i-round.json";
    try reqWriteOut(io, out_path, wire);
    try stdout.print("verdict: {s}\n", .{@tagName(verdict)});
    try stdout.print("badge: {s}\n", .{if (carl.p4i.earnsReplayBadge(verdict)) "earned" else "none"});
    try stdout.print("wrote {s}\n", .{out_path});
    try stdout.flush();
    if (verdict != .matched) std.process.exit(3);
}

/// `carl p4i-round-verify` — verify a minted round record: envelope
/// signatures, commitment binding, receipt hash. rc0 matched, rc3 anything
/// else (fail-closed, distinct verdicts never collapse).
fn cmdP4iRoundVerify(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const in_path = parseFlag(extra_args, "--in") orelse p4iDie("--in required", .{});
    const data = reqRead(io, allocator, in_path) catch |err| p4iDie("cannot read '{s}': {}", .{ in_path, err });
    const verdict = carl.p4i.verifyRoundRecord(allocator, data);
    try stdout.print("verdict: {s}\n", .{@tagName(verdict)});
    try stdout.print("badge: {s}\n", .{if (carl.p4i.earnsReplayBadge(verdict)) "earned" else "none"});
    try stdout.flush();
    if (verdict != .matched) std.process.exit(3);
}

/// `carl p4i-verify` — verify one signed commit/reveal envelope JSON
/// (op auto-detected). rc0 ok, rc1 bad_signature/malformed/op/version mismatch.
fn cmdP4iVerifyEnvelope(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const in_path = parseFlag(extra_args, "--in") orelse p4iDie("--in required", .{});
    const data = reqRead(io, allocator, in_path) catch |err| p4iDie("cannot read '{s}': {}", .{ in_path, err });
    const v = carl.json.parse(allocator, data) catch p4iDie("'{s}' is not valid JSON", .{in_path});
    const op = p4iJsonStr(v.get("op") orelse p4iDie("envelope json missing op", .{}), "envelope");
    const outcome = if (std.mem.eql(u8, op, "commit"))
        carl.p4i.verifyCommitEnvelope(allocator, data)
    else if (std.mem.eql(u8, op, "reveal"))
        carl.p4i.verifyRevealEnvelope(allocator, data)
    else
        p4iDie("envelope op must be commit|reveal (got '{s}')", .{op});
    try stdout.print("op: {s}\nresult: {s}\n", .{ op, @tagName(outcome.reason) });
    try stdout.flush();
    if (outcome.reason != .ok) std.process.exit(1);
}

// ---------------------------------------------------------------------------
// REPLAY REPORT — signed publication of what matched under a chosen
// verification mode (spec §6 Badge 4, §8.3; BUILDLOG Stage 3 line 48: run an
// explicit non-Qwencoin stock model under Qwencoin-enabled verification and
// publish what matched and why).
//
// `carl replay-report-mint` binds a p4i round record to an explicit
// checkpoint lineage (stock|qwencoin) + verification mode (standard|qwencoin)
// + per-evidence match items with reasons, and signs it with the verifier
// key. mode=qwencoin enforces the signer-set gate: the verifier key must be
// a pinned, non-revoked signer of a valid unexpired trust record.
// `carl replay-report-show` re-verifies the signature, re-checks the round
// binding and the gate, and prints the matched/mismatch table.
// ---------------------------------------------------------------------------

fn rrDie(comptime fmt: []const u8, args: anytype) noreturn {
    log.err("replay-report: " ++ fmt, args);
    std.process.exit(1);
}

/// Parse a p4i round-record JSON into a RoundRecord, re-verifying the
/// record's own signatures first (a malformed/badly-signed round fails).
fn rrParseRound(allocator: std.mem.Allocator, text: []const u8, what: []const u8) carl.p4i.RoundRecord {
    const verdict = carl.p4i.verifyRoundRecord(allocator, text);
    if (verdict == .malformed) rrDie("round record '{s}' is malformed or badly signed", .{what});
    const parsed = carl.json.parse(allocator, text) catch rrDie("round '{s}' is not valid JSON", .{what});
    // Ownership: the parsed tree is freed here; the three string fields are
    // duped out so the returned record owns them (a DebugAllocator leak here
    // would abort the exit path before buffered stdout flushes -- output
    // silently lost under redirection). Callers free job_id/model/verdict.
    defer parsed.deinit(allocator);
    const r: carl.p4i.RoundRecord = .{
        .protocol = carl.p4i.protocol_version,
        .job_id = allocator.dupe(u8, p4iJsonStr(parsed.get("job_id") orelse rrDie("round json missing job_id", .{}), "round")) catch rrDie("out of memory", .{}),
        .model = allocator.dupe(u8, p4iJsonStr(parsed.get("model") orelse rrDie("round json missing model", .{}), "round")) catch rrDie("out of memory", .{}),
        .worker_pk = p4iJsonHex32(parsed, "round", "worker_pk"),
        .commitment = p4iJsonHex32(parsed, "round", "commitment"),
        .salt = p4iJsonHex32(parsed, "round", "salt"),
        .output_sha256 = p4iJsonHex32(parsed, "round", "output_sha256"),
        .logprob_root = p4iJsonHex32(parsed, "round", "logprob_root"),
        .output_len = p4iJsonU64(parsed, "round", "output_len"),
        .logprob_count = p4iJsonU64(parsed, "round", "logprob_count"),
        .bond_sats = p4iJsonU64(parsed, "round", "bond_sats"),
        .commit_height = p4iJsonU64(parsed, "round", "commit_height"),
        .reveal_height = p4iJsonU64(parsed, "round", "reveal_height"),
        .commit_sig = p4iJsonHex64(parsed, "round", "commit_sig"),
        .reveal_sig = p4iJsonHex64(parsed, "round", "reveal_sig"),
        .verdict = allocator.dupe(u8, p4iJsonStr(parsed.get("verdict") orelse rrDie("round json missing verdict", .{}), "round")) catch rrDie("out of memory", .{}),
        .receipt_sha256 = p4iJsonHex32(parsed, "round", "receipt_sha256"),
    };
    // the record's own verdict field must agree with the re-computed verdict
    if (!std.mem.eql(u8, r.verdict, @tagName(verdict))) {
        rrDie("round record verdict field '{s}' disagrees with re-verification ({s})", .{ r.verdict, @tagName(verdict) });
    }
    return r;
}

/// Qwencoin-enabled signer-set gate (fail closed; distinct error names).
fn rrEnforceGate(
    io: std.Io,
    allocator: std.mem.Allocator,
    verifier_pk: [32]u8,
    mode: carl.replay_report.VerificationMode,
    extra_args: []const [:0]const u8,
) void {
    if (mode != .qwencoin) return;
    const tp = parseFlag(extra_args, "--trust-file") orelse
        rrDie("mode=qwencoin requires --trust-file <record> (Qwencoin-enabled verification demands a pinned verifier signer)", .{});
    const wire = reqRead(io, allocator, tp) catch |err| rrDie("cannot read trust record '{s}': {}", .{ tp, err });
    const now: i64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    carl.replay_report.checkQwencoinEnabled(verifier_pk, wire, now, allocator) catch |e| {
        rrDie("Qwencoin-enabled gate FAILED for verifier {s}: {s}", .{ reqHex32Static(verifier_pk), @errorName(e) });
    };
}

fn reqHex32Static(x: [32]u8) [64]u8 {
    var hex: [64]u8 = undefined;
    carl.secp.toHex(&x, &hex);
    return hex;
}

/// Parse --evidence "HEX32:0|1:reason;HEX32:0|1:reason;..." into items.
fn rrParseEvidence(allocator: std.mem.Allocator, spec: []const u8) []const carl.replay_report.EvidenceItem {
    var list: std.ArrayList(carl.replay_report.EvidenceItem) = .empty;
    var it = std.mem.splitScalar(u8, spec, ';');
    while (it.next()) |raw_item| {
        if (raw_item.len == 0) continue;
        const c1 = std.mem.indexOfScalar(u8, raw_item, ':') orelse
            rrDie("--evidence item '{s}' missing ':' after digest", .{raw_item});
        const c2 = std.mem.indexOfScalarPos(u8, raw_item, c1 + 1, ':') orelse
            rrDie("--evidence item '{s}' missing ':' after matched flag", .{raw_item});
        var digest: [32]u8 = undefined;
        const dh = raw_item[0..c1];
        if (dh.len != 64 or !hexToArr(&digest, dh)) rrDie("--evidence digest '{s}' is not 64 lowercase hex", .{dh});
        const mf = raw_item[c1 + 1];
        if (mf != '0' and mf != '1') rrDie("--evidence matched flag '{c}' must be 0 or 1", .{mf});
        const reason = raw_item[c2 + 1 ..];
        if (reason.len == 0) rrDie("--evidence item for {s} has an empty reason", .{dh[0..8]});
        list.append(allocator, .{
            .digest = digest,
            .matched = mf == '1',
            .reason = reason,
        }) catch rrDie("out of memory", .{});
    }
    if (list.items.len == 0) rrDie("--evidence spec is empty", .{});
    return list.toOwnedSlice(allocator) catch rrDie("out of memory", .{});
}

fn rrJsonEsc(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    // report strings are validated printable-ASCII (+job_id: no NUL); escape
    // only the JSON-special characters.
    var out = std.ArrayList(u8).empty;
    for (s) |c| {
        switch (c) {
            '"', '\\' => try out.appendSlice(allocator, &[_]u8{ '\\', c }),
            else => try out.append(allocator, c),
        }
    }
    return out.toOwnedSlice(allocator);
}

fn rrHex(allocator: std.mem.Allocator, x: [32]u8) ![]u8 {
    var hex: [64]u8 = undefined;
    carl.secp.toHex(&x, &hex);
    return allocator.dupe(u8, &hex);
}

/// `carl replay-report-mint` — sign the publication report for a round.
/// rc0 wrote the report, rc1 bad inputs/gate/binding failures.
fn cmdReplayReportMint(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const round_path = parseFlag(extra_args, "--round") orelse rrDie("--round required", .{});
    const lineage_s = parseFlag(extra_args, "--lineage") orelse rrDie("--lineage stock|qwencoin required", .{});
    const mode_s = parseFlag(extra_args, "--mode") orelse rrDie("--mode standard|qwencoin required", .{});
    const contract_s = parseFlag(extra_args, "--contract") orelse rrDie("--contract required (e.g. deterministic-v1)", .{});
    const evidence_s = parseFlag(extra_args, "--evidence") orelse rrDie("--evidence HEX32:0|1:reason;... required", .{});
    const lineage = carl.replay_report.CheckpointLineage.fromToken(lineage_s) orelse
        rrDie("--lineage must be stock|qwencoin (got '{s}')", .{lineage_s});
    const mode = carl.replay_report.VerificationMode.fromToken(mode_s) orelse
        rrDie("--mode must be standard|qwencoin (got '{s}')", .{mode_s});

    const sk = blk: {
        const s = parseFlag(extra_args, "--verifier-sk") orelse rrDie("--verifier-sk <64-hex|file> required", .{});
        break :blk parseMirrorSk(io, allocator, s) catch |err| rrDie("--verifier-sk: {}", .{err});
    };
    const verifier_pk = carl.secp.publicKeyFromSecret(sk) catch rrDie("--verifier-sk is not a valid secret key", .{});

    const round_text = reqRead(io, allocator, round_path) catch |err| rrDie("cannot read round '{s}': {}", .{ round_path, err });
    const round = rrParseRound(allocator, round_text, round_path);
    const evidence = rrParseEvidence(allocator, evidence_s);

    var rep: carl.replay_report.ReplayReport = .{
        .protocol = carl.replay_report.protocol_version,
        .job_id = round.job_id,
        .model = round.model,
        .worker_pk = round.worker_pk,
        .verifier_pk = verifier_pk,
        .commitment = round.commitment,
        .lineage = lineage,
        .mode = mode,
        .verdict = round.verdict,
        .evidence = evidence,
        .contract = contract_s,
        .signature = [_]u8{0} ** 64,
    };
    // fail closed: every evidence digest must BE a round digest, both must be
    // covered, verdict must agree, matched verdicts must not carry mismatches
    carl.replay_report.checkRoundBinding(rep, round) catch |e| {
        rrDie("report does not bind round '{s}': {s} (evidence digests must be the round's output_sha256/logprob_root, both covered, verdict-agreeing)", .{ round.job_id, @errorName(e) });
    };
    rrEnforceGate(io, allocator, verifier_pk, mode, extra_args);

    rep.sign(sk) catch |e| rrDie("report signing failed: {}", .{e});
    // validate AFTER sign: validate() rejects the zero signature placeholder
    rep.validate() catch |e| rrDie("report validation failed: {s}", .{@errorName(e)});
    rep.verifySignature() catch |e| rrDie("report self-verify failed: {s}", .{@errorName(e)});
    const wire = rep.encode(allocator) catch |e| rrDie("report encode failed: {}", .{e});
    defer allocator.free(wire);

    // publication document: every field + signature + exact signed wire bytes
    var doc = std.ArrayList(u8).empty;
    try doc.appendSlice(allocator, "{\"protocol\":\"");
    try doc.appendSlice(allocator, rep.protocol);
    try doc.appendSlice(allocator, "\",\"job_id\":\"");
    try doc.appendSlice(allocator, try rrJsonEsc(allocator, rep.job_id));
    try doc.appendSlice(allocator, "\",\"model\":\"");
    try doc.appendSlice(allocator, try rrJsonEsc(allocator, rep.model));
    try doc.appendSlice(allocator, "\",\"worker_pk\":\"");
    try doc.appendSlice(allocator, try rrHex(allocator, rep.worker_pk));
    try doc.appendSlice(allocator, "\",\"verifier_pk\":\"");
    try doc.appendSlice(allocator, try rrHex(allocator, rep.verifier_pk));
    try doc.appendSlice(allocator, "\",\"commitment\":\"");
    try doc.appendSlice(allocator, try rrHex(allocator, rep.commitment));
    try doc.appendSlice(allocator, "\",\"lineage\":\"");
    try doc.appendSlice(allocator, lineage.token());
    try doc.appendSlice(allocator, "\",\"mode\":\"");
    try doc.appendSlice(allocator, mode.token());
    try doc.appendSlice(allocator, "\",\"verdict\":\"");
    try doc.appendSlice(allocator, rep.verdict);
    try doc.appendSlice(allocator, "\",\"contract\":\"");
    try doc.appendSlice(allocator, try rrJsonEsc(allocator, rep.contract));
    try doc.appendSlice(allocator, "\",\"evidence\":[");
    for (rep.evidence, 0..) |ev, i| {
        if (i != 0) try doc.appendSlice(allocator, ",");
        try doc.appendSlice(allocator, "{\"digest\":\"");
        try doc.appendSlice(allocator, try rrHex(allocator, ev.digest));
        try doc.appendSlice(allocator, "\",\"matched\":");
        try doc.appendSlice(allocator, if (ev.matched) "true" else "false");
        try doc.appendSlice(allocator, ",\"reason\":\"");
        try doc.appendSlice(allocator, try rrJsonEsc(allocator, ev.reason));
        try doc.appendSlice(allocator, "\"}");
    }
    try doc.appendSlice(allocator, "],\"signature\":\"");
    var sig_hex: [128]u8 = undefined;
    carl.secp.toHex(&rep.signature, &sig_hex);
    try doc.appendSlice(allocator, &sig_hex);
    try doc.appendSlice(allocator, "\",\"wire_hex\":\"");
    const wire_hex = try allocator.alloc(u8, wire.len * 2);
    carl.secp.toHex(wire, wire_hex);
    try doc.appendSlice(allocator, wire_hex);
    try doc.appendSlice(allocator, "\"}");

    var matched_count: usize = 0;
    for (rep.evidence) |ev| {
        if (ev.matched) matched_count += 1;
    }
    if (parseFlag(extra_args, "--out")) |out_path| {
        try reqWriteOut(io, out_path, doc.items);
        try stdout.print("wrote replay report to {s} ({d} bytes)\n", .{ out_path, doc.items.len });
        try stdout.print("job_id:     {s}\n", .{rep.job_id});
        try stdout.print("model:      {s}\n", .{rep.model});
        try stdout.print("lineage:    {s}\n", .{lineage.token()});
        try stdout.print("mode:       {s}\n", .{mode.token()});
        try stdout.print("verdict:    {s}\n", .{rep.verdict});
        try stdout.print("badge:      {s}\n", .{if (carl.replay_report.badgeEarned(rep.verdict)) "earned" else "none"});
        try stdout.print("evidence:   {d}/{d} matched\n", .{ matched_count, rep.evidence.len });
        try stdout.flush();
    } else {
        try stdout.writeAll(doc.items);
        try stdout.flush();
    }
}

/// `carl replay-report-show` — verify + publish what matched and why.
/// Accepts the mint JSON (wire_hex) or the raw wire bytes. rc0 badge earned,
/// rc3 valid but no badge, rc1 invalid report/gate/binding failure.
fn cmdReplayReportShow(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout: anytype,
    extra_args: []const [:0]const u8,
) !void {
    const in_path = parseFlag(extra_args, "--in") orelse rrDie("--in required", .{});
    const data = reqRead(io, allocator, in_path) catch |err| rrDie("cannot read '{s}': {}", .{ in_path, err });

    // JSON publication doc (wire_hex) or raw wire bytes
    var wire: []const u8 = data;
    var wire_buf: ?[]u8 = null;
    if (data.len > 0 and data[0] == '{') {
        const parsed = carl.json.parse(allocator, data) catch rrDie("'{s}' is not valid JSON", .{in_path});
        const wh = p4iJsonStr(parsed.get("wire_hex") orelse rrDie("report json missing wire_hex", .{}), "report");
        const buf = try allocator.alloc(u8, wh.len / 2);
        carl.secp.fromHex(wh, buf) catch rrDie("wire_hex is not valid hex", .{});
        wire = buf;
        wire_buf = buf;
    }
    defer if (wire_buf) |b| allocator.free(b);

    var rep = carl.replay_report.ReplayReport.decode(allocator, wire) catch |e|
        rrDie("report decode failed: {s}", .{@errorName(e)});
    defer rep.deinit(allocator);
    rep.verifySignature() catch |e| rrDie("report signature INVALID: {s}", .{@errorName(e)});

    // optional round re-binding
    var round: ?carl.p4i.RoundRecord = null;
    if (parseFlag(extra_args, "--round")) |rp| {
        const rd = reqRead(io, allocator, rp) catch |err| rrDie("cannot read round '{s}': {}", .{ rp, err });
        const r = rrParseRound(allocator, rd, rp);
        carl.replay_report.checkRoundBinding(rep, r) catch |e|
            rrDie("report does not bind round '{s}': {s}", .{ r.job_id, @errorName(e) });
        round = r;
    } else {
        // Print to stdout so the warning survives `>log 2>&1` merges (the
        // stderr/stdout offset-clobber pitfall) and is greppable by E2E.
        try stdout.print("warning: no --round given; binding not re-checked\n", .{});
    }
    rrEnforceGate(io, allocator, rep.verifier_pk, rep.mode, extra_args);

    // publish what matched and why
    try stdout.print("protocol:   {s}\n", .{rep.protocol});
    try stdout.print("job_id:     {s}\n", .{rep.job_id});
    try stdout.print("model:      {s}\n", .{rep.model});
    try stdout.print("worker_pk:  {s}\n", .{reqHex32Static(rep.worker_pk)});
    try stdout.print("verifier_pk: {s}\n", .{reqHex32Static(rep.verifier_pk)});
    try stdout.print("commitment: {s}\n", .{reqHex32Static(rep.commitment)});
    try stdout.print("lineage:    {s}\n", .{rep.lineage.token()});
    try stdout.print("mode:       {s}\n", .{rep.mode.token()});
    try stdout.print("verdict:    {s}\n", .{rep.verdict});
    try stdout.print("contract:   {s}\n", .{rep.contract});
    try stdout.print("badge:      {s}\n", .{if (carl.replay_report.badgeEarned(rep.verdict)) "earned" else "none"});
    try stdout.print("signature:  ok (BIP-340, verifier key)\n", .{});
    try stdout.print("evidence:\n", .{});
    var matched_count: usize = 0;
    for (rep.evidence, 0..) |ev, i| {
        const label = if (round) |r| (carl.replay_report.digestLabel(ev.digest, r) orelse "unknown") else "round-digest";
        try stdout.print("  [{d}] {s} {s} {s} reason=\"{s}\"\n", .{
            i + 1,
            label,
            reqHex32Static(ev.digest),
            if (ev.matched) "MATCHED " else "MISMATCH",
            ev.reason,
        });
        if (ev.matched) matched_count += 1;
    }
    try stdout.print("matched:    {d}/{d}\n", .{ matched_count, rep.evidence.len });
    try stdout.flush();
    if (!carl.replay_report.badgeEarned(rep.verdict)) std.process.exit(3);
}

test {
    _ = @import("carl");
}
