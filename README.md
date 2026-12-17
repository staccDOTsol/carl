<a href="https://fullstacc.fun"><img src="https://fullstacc.fun/hero.svg" alt="FullStacc Radio — Night Shift 24/7. Listen live." width="100%"></a>

▶ **[Listen live — FullStacc Radio 24/7](https://fullstacc.fun)** · [Embed the player](https://fullstacc.fun/embed) · [Stream URL](https://fullstacc.fun/stream)

---

# carl

A BitTorrent client written in pure Zig. The BitTorrent core has zero Zig package dependencies; the optional Nostr integration vendors [libsecp256k1](https://github.com/bitcoin-core/secp256k1) (C) for BIP-340 Schnorr signatures.

**This fork is the means layer for [Qwen4 Protection](https://github.com/staccDOTsol/qwen4-protection)** — install-and-forget defensive protection powered by a Qwen4 coordinator. The whole fork (transport, catalog, workers, verification) exists to distribute, resource, and audit the protection loop. See [SPEC.md](SPEC.md) for the merged end-to-end spec: failure modes first, the formal pitch feature set (same-Wi-Fi discovery, agent pivot, qwen defen / qwen attac CTAs, hit/miss ratios), and the delivery sequence.

## Features

- **Full BitTorrent protocol** -- peer wire protocol, choking algorithm, rarest-first piece selection, endgame mode
- **Multiple peer discovery methods** -- HTTP/HTTPS trackers, UDP trackers, DHT (distributed hash table), magnet links
- **Web seeding** -- download pieces over HTTP when peers are scarce
- **Metadata exchange** -- fetch torrent metadata from peers using the extension protocol
- **Resume support** -- verifies existing pieces on startup and continues where you left off
- **Multi-file torrents** -- single and multi-file torrent support with proper file mapping
- **Seeding** -- upload mode with incoming connection support
- **Proxy / anonymous mode** -- route peers and trackers through a SOCKS5/SOCKS5h or HTTP proxy, hiding your real IP from the swarm ([docs](docs/proxy.md))
- **Nostr discovery** -- publish torrents you seed as NIP-35 events and find others' torrents via `carl search`; per-seeder peer-announces over a custom kind 30078 feed peers into download sessions
- **Shared drives over Nostr** -- sync a folder across machines and people: publishers watch a directory, subscribers mirror it and re-seed, converging on every edit via a custom kind 30035 drive index ([docs](docs/drive.md))

## Protocol Support

| BEP | Name | Description |
|-----|------|-------------|
| [3](https://www.bittorrent.org/beps/bep_0003.html) | The BitTorrent Protocol | Core peer wire protocol, handshake, messages, choking |
| [5](https://www.bittorrent.org/beps/bep_0005.html) | DHT Protocol | Kademlia DHT for decentralized peer discovery |
| [9](https://www.bittorrent.org/beps/bep_0009.html) | Extension for Peers to Send Metadata Files | `ut_metadata` for magnet link metadata download |
| [10](https://www.bittorrent.org/beps/bep_0010.html) | Extension Protocol | Standardized extension message framework |
| [12](https://www.bittorrent.org/beps/bep_0012.html) | Multitracker Metadata Extension | Tiered announce-list with failover |
| [15](https://www.bittorrent.org/beps/bep_0015.html) | UDP Tracker Protocol | Binary UDP tracker communication |
| [19](https://www.bittorrent.org/beps/bep_0019.html) | WebSeed - HTTP/FTP Seeding | HTTP piece downloads via `url-list` |

### Nostr (optional discovery layer)

| Spec | Purpose |
|------|---------|
| [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md) | Events, relay protocol, REQ/EVENT/CLOSE messages |
| [NIP-19](https://github.com/nostr-protocol/nips/blob/master/19.md) | bech32 encoding (`npub`, `nsec`, `note`) |
| [NIP-35](https://github.com/nostr-protocol/nips/blob/master/35.md) | Kind 2003 torrent index events |
| custom kind 30078 | Carl's NIP-33-parameterized peer-announce events (one per `(pubkey, infohash)`) |
| custom kind 30035 | Carl's NIP-33-parameterized drive-index events (one per `(pubkey, drive)`) |

## Building

Requires **Zig 0.16.0**, matching the version pinned in CI and `build.zig.zon`.
The build fetches `libsecp256k1`
via `build.zig.zon` on first run; everything else is pure Zig.

```sh
zig build          # compile
zig build test     # run tests
zig fmt src/       # format
```

Or using the Makefile:

```sh
make               # build
make check         # test
make install       # install to /usr/local/bin (PREFIX=/usr/local)
make fmt           # format
```

## Usage

### Download a torrent

```sh
# From a .torrent file
carl download ubuntu-24.04-desktop-amd64.iso.torrent

# From a magnet link (quote the URI to prevent shell splitting)
carl download 'magnet:?xt=urn:btih:...'

# From a URL
carl download https://archlinux.org/releng/releases/2026.04.01/torrent/

# With options
carl download file.torrent --output-dir ~/Downloads --port 6882
```

Without `--output-dir`, downloads land in carl's **work dir** — the single
download + seed directory shared by the CLI, the daemon, and the desktop app:
`$CARL_DIR` if set, else the download folder picked in the app's Settings,
else `~/Downloads/carl`. Anything in that directory can be reseeded directly:
`carl seed <file.torrent>` (no data-dir needed) and the desktop app both read
from it, and finished downloads keep seeding from it.

### Inspect a torrent file

```sh
carl info file.torrent
```

Output:

```
name:         archlinux-2026.04.01-x86_64.iso
announce:     udp://tracker.example.com:1337/announce
piece length: 524288
pieces:       2932
comment:      Arch Linux 2026.04.01
info hash:    157e0a57e1af0e1cfd46258ba6c62938c21b6ee8

files (1):
  archlinux-2026.04.01-x86_64.iso (1536851968 bytes)
```

### Query a tracker

```sh
carl announce file.torrent
```

### Seed existing data

```sh
carl seed file.torrent /path/to/data --port 6881

# data-dir omitted: seeds from the shared carl work dir (~/Downloads/carl),
# where downloads land — drop a file there to reseed it
carl seed file.torrent
```

### Anonymous mode (proxy)

Route peers and trackers through a SOCKS5/SOCKS5h or HTTP proxy with `--proxy`:

```sh
# SOCKS5 with remote DNS (recommended -- no DNS leak)
carl download file.torrent --proxy socks5h://127.0.0.1:1080

# With authentication
carl download file.torrent --proxy socks5h://user:pass@127.0.0.1:1080

# HTTP CONNECT proxy
carl announce file.torrent --proxy http://127.0.0.1:3128
```

When a proxy is set, carl fails closed: DHT, UDP trackers, web seeds, and the
incoming listener are disabled so nothing bypasses the proxy. `http://` and
`https://` trackers are tunneled (HTTPS runs cert-verified TLS over the proxied
stream); UDP trackers are not. See [docs/proxy.md](docs/proxy.md) for proxy
setup on Linux/macOS and how to verify there are no leaks.

### Discover torrents on Nostr

```sh
# Generate a keypair (written to ~/.config/carl/nsec with 0600 perms)
carl nostr-keygen

# Search public relays for kind-2003 torrent events
carl search "ubuntu" --limit 20

# Use a specific relay
carl search "linux iso" --relay wss://relay.damus.io
```

### Seed and announce on Nostr

```sh
# Publish a NIP-35 (kind 2003) torrent event and a kind 30078 peer-announce
# every time you start seeding. Peers using `carl download --nostr` will see
# your announce and dial you directly.
carl seed file.torrent /path/to/data --nostr --external-ip 203.0.113.7 \
    --description "My release notes"
```

### Seed behind Tor (hidden service)

Requires a running `tor` with ControlPort and cookie auth (default
`127.0.0.1:9051`, cookie at `~/.tor/control_auth_cookie`):

```sh
carl seed file.torrent /path/to/data --tor-seed --nostr \
    --description "Seeded over Tor"

# Leechers must use Tor SOCKS (remote DNS)
carl download file.torrent --nostr --proxy socks5h://127.0.0.1:9050
```

Carl creates an ephemeral v3 onion, listens on `127.0.0.1`, and publishes the
`.onion` endpoint in kind 30078 (no public IPv4). Leechers dial the onion via
`--proxy socks5h://127.0.0.1:9050`. Tracker/DHT announces are disabled so your
real IP is not leaked to trackers.

Full details (proxy split, security, E2E test, troubleshooting):
[docs/tor-hidden-service.md](docs/tor-hidden-service.md).

#### Keeping relay traffic off clearnet

With `--proxy`, relay connections are tunneled too, so the relay never learns
your real IP:

- `wss://` relays run cert-verified TLS on top of the proxied stream -- the
  proxy only ever sees ciphertext. Works with public relays over Tor.
- `ws://` relays (e.g. a relay's `.onion` address) ride the SOCKS tunnel
  directly; Tor secures the plaintext WebSocket. CA verification is skipped for
  `.onion` hosts since Tor authenticates the address.

```sh
# Public wss relay, fully over Tor:
carl search "ubuntu" --relay wss://nos.lol --proxy socks5h://127.0.0.1:9050

# Onion relay (clearnet never touched at all):
carl search "ubuntu" --relay ws://<relay-v3-address>.onion \
    --proxy socks5h://127.0.0.1:9050
```

Relays default to `~/.config/carl/relays` (one URL per line) when not passed
explicitly. See [issue #30](https://github.com/vincenzopalazzo/carl/issues/30).

### Download using Nostr peer-discovery

```sh
# Subscribes to kind 30078 events filtered by infohash and dials IPv4 or
# `.onion` peers (onion requires --proxy socks5h://…). Routable IPv4 only.
carl download file.torrent --nostr
```

The relay list lives at `~/.config/carl/relays` (one URL per line, `#` for
comments); if absent, carl falls back to three well-known public relays.

**Privacy note:** publishing peer-announce events ties your Nostr pubkey to
the infohashes you seed. If that bothers you, generate a fresh key per
seeding session and don't share it.

## Architecture

```
src/
  main.zig         CLI entry point (info, announce, download, seed)
  lib.zig          Public library module
  bencode.zig      Bencode encoder/decoder
  metainfo.zig     .torrent file parser
  magnet.zig       Magnet URI parser
  wire.zig         Peer wire protocol (handshake, messages)
  peer.zig         Per-peer TCP connection state machine
  session.zig      Central event loop, choking, piece selection
  piece.zig        Block/piece tracking and SHA-1 verification
  storage.zig      Multi-file disk I/O
  tracker.zig      HTTP/HTTPS tracker client
  udp_tracker.zig  UDP tracker client (BEP 15)
  dht.zig          Kademlia DHT (BEP 5)
  extension.zig    Extension protocol / metadata exchange (BEP 9/10)
  proxy.zig        SOCKS5/SOCKS5h + HTTP CONNECT proxy tunneling

  # Nostr (optional discovery layer)
  secp.zig         BIP-340 Schnorr wrapper over vendored libsecp256k1
  ws.zig           Minimal RFC 6455 WebSocket client (wss via std.http.Client)
  nostr.zig        NIP-01 events, canonical id hashing, sign/verify, filters
  nip19.zig        Bech32 codec for npub/nsec/note + TLV decoder
  nip35.zig        Kind 2003 torrent index event builder/parser
  peer_announce.zig  Kind 30078 peer-announce builder/parser + IP safety filter
  tor_control.zig  Tor ControlPort ADD_ONION / DEL_ONION for v3 hidden services
  relay.zig        Connect to a relay, subscribe-collect-until-EOSE, publish-and-wait
  nostr_config.zig  ~/.config/carl/{nsec,relays} read/write
```

### Session internals

The session manages the download lifecycle:

- **Choking algorithm** -- 4 upload slots + 1 optimistic unchoke, recalculated every 10s per BEP 3
- **Rarest-first piece selection** -- prioritizes pieces with lowest availability across connected peers
- **Endgame mode** -- when all remaining pieces are in-flight, duplicate requests are sent to multiple peers
- **Multi-tracker failover** -- tries announce-list tiers in order, falls back to DHT
- **Web seed fallback** -- downloads pieces over HTTP when peer connections are insufficient
- **Piece verification** -- SHA-1 hash check on every completed piece
- **Resume** -- on startup, existing data is verified and only missing pieces are requested

## Links

- Source & releases: https://github.com/staccDOTsol/carl
- Listed on [nostrapps.com](https://nostrapps.com/) (Nostr apps directory)

## Roadmap: End-to-End Carl Fleet (Onion-Only)

**Goal:** Build a complete vertical slice per `carl-fleet-e2e-spec.md`: a 1:1 Hugging Face catalog, BitTorrent artifact distribution over Tor v3 onion services, a marketplace of independent inference workers, and an aichat.fyi-style chat UI. **Every runtime path is onion-only — no clearnet fallback, no `https://` discovery, no tracker-only mode.**

> **Honesty note:** this matrix is a literal reading of the spec against the current tree. It is NOT a release claim. Most of the fleet is not built yet. The fork is a BitTorrent client with Tor-hidden-service seeding and *clearnet* Nostr discovery — the discovery layer is exactly what the spec says to replace.

### Spec coverage matrix (hit / miss)

Legend: ✅ hit · 🟡 partial · ❌ miss (not built) · ⛔ present but **violates** onion-only invariant

| # | Spec requirement (§) | Status | Evidence / gap |
|---|----------------------|--------|----------------|
| 1 | BitTorrent peer-wire core, choke, rarest-first, resume (§4) | ✅ | `wire.zig`, `session.zig`, `peer.zig`, `piece.zig`, `resume_data.zig` — upstream-tested |
| 2 | Tor v3 hidden-service **seeding** (ADD_ONION) (§2, §4) | ✅ | `tor_control.zig` creates ephemeral v3 onion; `--tor-seed` path |
| 3 | SOCKS5/5h + HTTP CONNECT proxy tunneling (§4) | ✅ | `proxy.zig` — fail-closed anonymity mode |
| 4 | **Onion-only peer discovery / rendezvous** (§4) | ❌ | Spec requires onion rendezvous returning v3 seed endpoints. Tree has **none** — needs `rendezvous.zig` |
| 5 | Nostr discovery via relays (§4 "replace clearnet") | ✅ | Onion-only (2026-12-11): relay defaults REMOVED, dial gate rejects non-`.onion` URLs, `nostr_config` fail-closed (`error.NoRelays`, no silent fallback), daemon/CLI surface structured errors — no clearnet egress path remains |
| 5b | **Onion-only bootstrap**: ≥2 bundled bootstrap onion addresses + trust keys; user-supplied signed import without app update (§2, §4) | ✅ | `bootstrap.zig` (2026-12-12): canonical signed Bootstrap record (domain tag, BIP-340, strict key-order decode), bundled pinned root `bootstrap_default.btr` (2 onion rendezvous + trust key, `@embedFile`), trust-gated import (pinned signer, rollback protection, expiry) into `bootstrap.imported.btr` store with bundled fallback; CLI `bootstrap-show/import/gen`; relay resolution = relays config → active record. E2E-verified; suite 378/378 |
| 6 | Public trackers / DHT / uTP / LAN / clearnet webseed (§4 "disable") | ⛔ | `tracker.zig`, `udp_tracker.zig`, `dht.zig`, webseed in `session.zig` all active. Only disabled under `--proxy`. Spec: disable outside app too. (DHT bootstrap nodes are gated behind `anonymized()` in `session.zig` — dead code on Tor routes) |
| 7 | BitTorrent v2 / BEP 52 (§4) | ❌ | Only v1. (`v2` grep hits are `sqlite3_prepare_v2` + nostr tags, not BEP 52) |
| 8 | HF 1:1 catalog: repo IDs, cards, revisions, paths (§3) | ❌ | 0 files reference catalog/HF. Needs `catalog.zig` + importer |
| 9 | Canonical versioned manifests, domain separation (§3) | ✅ | `manifest.zig` (2026-12-11): release manifest + run-profile record, bencode canonical bytes with domain tags (`carl/release-manifest/v1`, `carl/run-profile/v1`, `carl/run-profile-sign/v1`), BIP-340 signer, leak-safe two-phase decode, validators reject dup/case-fold/traversal/version issues; `onion.zig` discovery record (descriptor hash → seed onions). WSL2 suite 352/352 |
| 10 | Run gate: resolve→cache→fetch→verify SHA-256→admit (§3) | ❌ | Not built. Current verify is per-piece SHA-1 only |
| 11 | Qwencoin anchor + Merkle leaf→root proof (§3, §6) | ❌ | 0 `qwencoin`/`anchor`/`merkle` hits |
| 12 | Signed worker offers + scheduling (§5) | ❌ | `worker` hits are DHT/mirror threads, not inference workers |
| 13 | OpenAI-shaped streaming inference endpoint (§5) | ❌ | Not built |
| 14 | Receipts: bind job→model→offer, settle once (§5) | ❌ | 0 `receipt` hits |
| 15 | Payments: x402-style capped fixed-price (§5) | ❌ | 0 `x402` hits |
| 16 | Replay verification badge (§6) | ❌ | `replay` hits are drive-state replay, not inference replay |
| 17 | 4 distinct verification badges (§6) | ❌ | Not built |
| 18 | Discover / Chat / Library UI (§7) | ❌ | 0 `chat` hits. Desktop app exists upstream but not the fleet views |
| 19 | Network-isolated daemon + OS-ACL IPC (§2) | 🟡 | `daemon.zig`, `manager.zig` exist; no ACL isolation or network-less renderer |
| 20 | Desktop targets: macOS/Windows/Linux x64+arm64 (§7) | 🟡 | Linux/macOS build; **Windows native blocked** (see below) |
| 21 | iPhone demo + on-device Qwen4 gate (§7) | ❌ | Not started |

**Tally: 4 ✅ · 2 🟡 · 16 ❌/⛔.** The transport primitives exist; the fleet (catalog, onion-only discovery, workers, receipts, payments, badges, UI) does not.

### What must change to satisfy onion-only (the correction)

The spec's hard invariant: *"All runtime discovery, catalog assets, torrent traffic, chat streams, rendezvous, receipt lookups, and checkout use onion services. No … clearnet fallback."* Concretely:

1. **Kill clearnet discovery.** The Nostr relay path (`wss://…`) and public trackers/DHT must not dial the open internet. Replace with onion rendezvous services that return validated v3 seed endpoints.
2. **Restrict egress to Tor.** Force every outbound socket through the Tor SOCKS port; an accidental library dial must fail, not leak.
3. **Prove it.** Network trace showing zero direct egress for discovery *and* payload; killing Tor must stop both paths.

### Upstream E2E findings (from `docs/tor-hidden-service.md`, verified 2026-06-03)

- **Payload went over Tor; discovery didn't.** Mac-to-VPS transfer matched SHA-256, but Nostr still used clearnet. *Mitigation:* ship signed `.torrent` metadata with a v3 onion seed, then add onion-only peer discovery. Restrict client egress to Tor and test that killing Tor stops both paths.
- **Magnet-only metadata could stall;** a sparse output looked like zeros before completion. *Mitigation:* ship the full `.torrent`, keep partials out of the runnable/reseedable library, and expose files only after piece **and** final-file verification.
- **Seed onions change on restart.** *Mitigation:* use persistent keys for dedicated seeds, or expire and re-sign announcements when an address changes. Test restart + rediscovery with a multi-file model, not just the upstream PDF.

**What Carl's upstream E2E actually found** (from [tor-hidden-service.md](https://github.com/vincenzopalazzo/carl/blob/main/docs/tor-hidden-service.md#verified-end-to-end-test-2026-06-03)):

- The payload went over Tor; discovery didn't. Mac-to-VPS transfer matched SHA-256, but Nostr still used clearnet. Mitigation: ship signed .torrent metadata with a v3 onion seed, then add onion-only peer discovery. Restrict client egress to Tor and test that killing Tor stops both paths.
- Magnet-only metadata could stall; a sparse output looked like zeros before completion. Mitigation: ship the full .torrent, keep partials out of the runnable/reseedable library, and expose the files only after piece and final file verification.
- Seed onions change on restart. Mitigation: use persistent keys for dedicated seeds, or expire and re-sign announcements when an address changes. Test restart and rediscovery with a multi-file model, not just the upstream PDF.

### Product feedback incorporated

- **HF is the catalog, not the trust authority.** Keep repo IDs, revisions, paths, and cards 1:1. An importer can fetch upstream; clients stay onion-only. Matching local HF files can reseed without fetching again. Treat hostile artifacts as a real threat (the "intelligence honeypots are widespread" claim is *not* verified).
- **Nobody should check a SHA manually.** One person you already trust can vouch for the exact manifest digest and runner using the existing Qwencoin/AIChat trust graph. The client still hashes its own files. Keep personal vouches private by default; slash only objectively provable claims covered by the rules. A matching hash is **not** a safety badge: no publisher code by default, and sandbox execution without network or secrets.
- **The fleet is the product, not just a downloader.** Keep stock HF models intact. Prove two independent operators can discover, fetch, reseed, and settle a paid run directly, without credits or reputation points. Separate membership, file integrity, and inference replay on the receipt. Tor doesn't hide prompts from the worker; remote is explicit, and on-device Qwen4 on iPhone stays a separate test gate.

**Feedback on our product spec** (user review of draft 1):

- HF is the catalog, not the trust authority. Keep repo IDs, revisions, paths, and cards 1:1. An importer can fetch upstream; clients stay onion-only. Matching local HF files can reseed without fetching again. Treat hostile artifacts as a real threat; I didn't verify the claim that intelligence honeypots are widespread.
- Nobody should check a SHA manually. One person you already trust can vouch for the exact manifest digest and runner using the existing Qwencoin/AIChat trust graph. The client still hashes its own files. Keep personal vouches private by default; slash only objectively provable claims covered by the rules. A matching hash is not a safety badge: no publisher code by default, and sandbox execution without network or secrets.
- The fleet is the product, not just a downloader. Keep stock HF models intact. Prove two independent operators can discover, fetch, reseed, and settle a paid run directly, without credits or reputation points. Separate membership, file integrity, and inference replay on the receipt. Tor doesn't hide prompts from the worker; remote is explicit, and on-device Qwen4 on iPhone stays a separate test gate.

### Build status

- **Linux (x86_64-musl):** ✅ **verified.** `zig build -Doptimize=ReleaseSafe -Dtarget=x86_64-linux-musl` → static ELF, 22 MB. Runs clean under WSL2 (Ubuntu-24.04); full CLI works.
- **Tests:** ✅ **352/352 pass** under WSL2 native filesystem (317 upstream baseline + onion-gate/manifest/run-profile/discovery-record tests). (One `resume_data` mtime test fails only when run from `/mnt/c` — a 9P coarse-timestamp artifact, not a real bug; passes from native ext4.)
- **Windows native:** ⛔ blocked — 7 compile errors. Root cause: the connect helpers use raw POSIX libc (`std.c.socket`→`fcntl`→`connect`→`poll`→`getsockopt`), but on Windows `std.c.fd_t` is `HANDLE` while `std.c.socket()` returns `c_int`, and `posix.read`/`setsockopt`/`Sigaction`/`poll` are POSIX-only. Needs a Winsock2 compat layer (`src/windows_compat.zig` scaffolded, not yet wired in).
- **Fast path:** cross-compile for Linux and run under WSL2 to validate the vertical slice while the Windows port lands.

### Delivery sequence (spec §8)

1. **Transport** — fork baseline, remove clearnet discovery, manifest + one onion seed, transfer a redistributable fixture, prove no direct egress. *(in progress)*
2. **Catalog & reuse** — project exact HF revisions over onion, two seeds, zero-redownload reuse, corrupt-piece rejection, Qwencoin anchor + negative cases.
3. **Desktop slice & open fleet** — two dissimilar desktop targets, stock model on supported backends, stream from independent onion workers, verifier replay.
4. **Payments** — two independent paid workers, quote/cap/success/duplicate/cancel/timeout/dispute, no double-settlement.
5. **iPhone** — real-device local candidate + remote Qwen4 via onion, no silent fallback, resumable download.

---

## License

[GPL-2.0](LICENSE)
