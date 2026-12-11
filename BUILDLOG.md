# Carl Fleet — Build Log

Spec: C:/Users/User/AppData/Local/hermes/profiles/ds/attachments/carl-fleet-e2e-spec.md (draft 1, 2026-12-11)
Repo: C:/Users/User/carl-fleet (fork staccDOTsol/carl @ 6839782, v0.3.2; has daemon/api/i2p beyond upstream)
Env: Windows x64. Zig 0.16.0: C:/Users/User/tools/zig-x86_64-windows-0.16.0/zig.exe (bash PATH: /c/Users/User/tools/zig-x86_64-windows-0.16.0)

## NEXT ACTION
Clearnet discovery defaults KILLED (item below checked off, 334/334 tests green). Next: onion-only bootstrap — bundle ≥2 bootstrap onion addresses + trust keys; user-supplied signed bootstrap import without app update. NOTE: uncommitted WIP manifest.zig + onion.zig (+ lib.zig test wiring) exists in the tree toward the canonical-manifest/rendezvous items — compiles and passes its tests; continue from there or commit it as its own item. Tor infra is READY (9050/9051, supervised). Windows-native build remains BLOCKED pending transport-layer redesign (see Stage 0 note) — do not attempt windows_compat wiring, it cannot work.

## Stage 0 — Baseline (4/5 done; Windows-native build blocked, root-caused below)
- [x] Clone fork, inventory layout (v0.3.2; src has daemon, api, manager, seeding, i2p_sam/i2p_seed, ws_server)
- [x] Install Zig 0.16.0 (zip → C:/Users/User/tools/zig-x86_64-windows-0.16.0)
- [x] **Linux build: PASS** — `zig build -Doptimize=ReleaseSafe -Dtarget=x86_64-linux-musl` → static ELF x86-64, 22 MB, runs clean under WSL2 (Ubuntu-24.04), full CLI `--help` works
- [x] **Test suite: 317/317 PASS** under WSL2 native filesystem. (One resume_data mtime-granularity test fails only when run from `/mnt/c` — 9P coarse-timestamp artifact, not a real bug; passes 317/317 from native ext4.)
- [ ] carl builds on **Windows x64** — BLOCKED (root cause proven, needs design decision, not compat wiring). Zig 0.16 has TWO incompatible Windows socket models: (a) Winsock2 (`std.c.socket`, what carl hand-rolls: fcntl/connect/poll/getsockopt) and (b) the std.Io.net Threaded backend, which on Windows uses **AFD kernel handles via DeviceIoControl** (`openSocketAfd`, IOCTL_AFD_CONNECT/RECEIVE — std/Io/Threaded.zig:12386,12598,12635). A Winsock SOCKET cannot be driven by `io.vtable.netRead` and vice versa. Meanwhile std.posix on Windows = std.c (use_libc): `fd_t`=HANDLE≠c_int (fcntl type errors), `pollfd`=void, `read`/`write`/`setsockopt`/`sigaction` = @compileError/void (posix.zig:402, os/windows.zig). carl's bounded-connect needs non-blocking connect+poll, but std.Io.net connect has NO timeout support (`@panic("TODO ... with timeout")` Threaded.zig:12458). Real fix = rewrite carl's transport layer onto std.Io.net vtable API on both platforms + solve connect-timeout gap + SetConsoleCtrlHandler + no socketpair for daemon IPC. Large refactor; risks the green Linux build + 317/317 tests. `src/windows_compat.zig` (Winsock2 shims) is NOT a sufficient fix — call sites also store sockets in Net.Stream and use io.vtable I/O.
- [x] Tor installed (2026-12-11): Tor Expert Bundle 16.0.4 / tor 0.4.9.18 → C:/Users/User/tools/tor-bundle/tor.exe; config C:/Users/User/.tor/torrc (SocksPort 9050, ControlPort 9051, CookieAuthentication, cookie at ~/.tor/control_auth_cookie, datadir ~/.tor/data, log ~/.tor/tor-log.txt). VERIFIED: Bootstrapped 100% (done); control-port cookie AUTHENTICATE → `250 OK`, GETINFO version → 0.4.9.18, bootstrap-phase → 100; SOCKS egress via `curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip` → `{"IsTor":true,"IP":"185.195.71.244"}`. Supervised: TorWatchdog schtask (every 5 min, start-tor.cmd) + Startup copy; tor running detached (PID 32928).
- [x] Metainfo audit (2026-12-11): **v1 SHA-1 ONLY — no BEP 52 v2 support; do NOT claim BEP 52 compat.** Evidence: piece.zig hashes pieces with SHA-1 only (piece.zig:211,395); metainfo.zig computes info_hash = SHA-1(raw info dict) and parses `pieces`/`piece length`/`length`/`files` (metainfo.zig:305,360,443,608); zero references to `file tree`, `mtree`, `file_hash`, or v2 anywhere in src. Behavior on v2-only .torrent (no `pieces` key): parse fails MissingField → fail-closed, good. Hybrid v1+v2 torrents parse and work as v1. Verdict: E2E fixture torrents MUST be v1; if v2 ever needed, implement it as an explicit stage item, never by silent assumption.

## Stage 1 — Transport (spec §8.1)
- [x] Kill clearnet discovery defaults (2026-12-11): relay.zig default_relays REMOVED + dial gate returns error.NotOnion for any non-.onion ws/wss URL (relay.zig:366); nostr_config.zig fail-closed — missing/empty/all-clearnet config → error.NoRelays (no silent defaults), onion-only read/write via isOnionRelayUrl gate; daemon.zig surfaces NoRelays as structured error (6 sites, no fallback); main.zig --relay rejects non-onion URLs. Remaining wss:// strings are test fixtures/docs only (api.zig:841, daemon.zig:1600, relay.zig:740, ws.zig). Verified: WSL2 native rebuild + full suite 334/334 PASS (317 baseline + onion-gate/manifest/onion tests).
- [ ] Onion-only bootstrap: ≥2 bootstrap onion addresses + trust keys bundled; user-supplied signed bootstrap import without app update
- [x] Canonical release manifest (2026-12-11): src/manifest.zig — versioned (MANIFEST_VERSION=1), domain-separated bytes (`carl/release-manifest/v1` tag + bencode, keys sorted); fields provider, repo_id, upstream_revision (immutable 40-hex git commit id), published_at, mirror_signer, license/redistribution status, sorted entries (path, byte_length, sha256, digest_source, torrent_descriptor_hash). Separate run-profile record: RunProfile (same file) — binds required_paths, runner_build_id, tokenizer, template, quant, context_limit, test_evidence + release_digest binding; own domain tag `carl/run-profile/v1`; self-contained signer+signature (BIP-340); run_profile_id = hex(profileDigest) for worker offers (spec §5). Separate discovery record: onion.zig DiscoveryRecord (descriptor hash → seed onions; seed rotation ≠ identity change).
- [x] Manifest validator (2026-12-11): validate() rejects duplicate paths, case-fold collisions, path traversal, unsupported versions, unsorted entries, empty entries; DigestSource enum labels mirror-observation digests (`mirror_observation`) vs publisher-pinned (`pinned_upstream`) — never conflated, never treated as Hub ETag; two-phase decode (borrow+typecheck, then dupe) so adversarial input can't leak memory; validate-failure path frees via errdefer chain only (double-free fixed). RunProfile validator mirrors: unsorted/duplicate/traversal paths, zero release digest, zero/absurd context limit, empty fields all rejected. RunProfile signing uses a separate canonicalization (signature key omitted, `carl/run-profile-sign/v1` tag) so the signature never covers itself — storing the sig does not change the signing digest (regression test pins this); run_profile_id = hex of the full wire digest. Verified: WSL2 full suite 352/352 PASS (334 + 18 runprofile tests), direct binary run "All 351 tests passed". NOTE: `failed command: <test binary>` lines appear in green WSL test logs too (test stdout leaks into zig's --listen IPC stream, Zig 0.16.0 quirk) — trust exit code + Build Summary, not that line.
- [ ] One onion mirror/seed serving signed snapshot + manifests + descriptors; ephemeral or persistent v3 via tor_control.zig
- [ ] Redistributable fixture torrent (small, permissive license); seed→leech transfer fully over onion; SHA-256 match both sides
- [ ] Network trace: zero clearnet egress for discovery+payload; Tor-down behavior test (fail closed, structured error)
- [ ] v2/BEP 52: either implement or document chosen implementation before any BEP 52 claim

## Stage 2 — Catalog & reuse (spec §8.2)
- [ ] HF catalog importer (ONLY component allowed HF egress; runs standalone): repo ids, public cards, license metadata, revisions, file paths+sizes; snapshot time + import coverage + missing/unknown exposed; never mark first snapshot complete without upstream comparison
- [ ] Deleted/restricted entries → unavailable for new redistribution; freshness reported
- [ ] Qwencoin anchor: digest/batch Merkle root of canonical manifests; leaf→anchor proof + separately validated inclusion status; pending/confirmed/stale/reorged states; never pick release just because hash is on chain
- [ ] Trust keys: pinned operator keys, signed rotation, rollback protection, revocation
- [ ] Run gate: resolve trusted manifest+anchor → check HF cache/local store → fetch missing verified pieces → full-file SHA-256+length for every required file → atomic immutable admission → runner opens exact objects
- [ ] Zero-redownload reuse: adopt existing verified HF bytes via content-addressed store (not mutable cache path)
- [ ] Resume from verified piece state; recheck untrusted resumed bytes; no rehash of unchanged immutable objects for UI
- [ ] Corrupt pieces → quarantine/discard, retry other seed, NO bypass button; failure states: unconfirmed/stale manifest, no complete source, insufficient disk, hash mismatch, unsupported format, missing runtime
- [ ] Two independent seeds; matching bytes across both; refuse to run corrupted/untrusted artifact
- [ ] Negative tests: bad anchor, reorged anchor, stale manifest

## Stage 3 — Desktop slice & open fleet (spec §8.3)
- [ ] Worker offer signing: worker key, v3 onion endpoint, run_profile_id, model digest, tools/context, price+currency, payout address, verification profile, expiration, concurrency; liveness check over onion rate-limited
- [ ] Scheduler: explicit model+verification mode; filter context/capacity/price ceiling; warm-worker preference; sticky multi-turn; server-enforced context incl tool schema+reserve; structured capacity errors; no silent reroute/model switch
- [ ] Request: OpenAI-shaped streaming + capability discovery + signed quote/status + cancel + receipt lookup; job ID bound to canonical request commitment/profile/quote/deadline/verification mode; salted high-entropy prompt commitments (never raw prompts or guessable hashes on chain/discovery); verifiers get prompt material only when authorized
- [ ] Terminal states explicit: cancel/truncate/tool-failure; never report blank stream as completed
- [ ] Four badges distinct: catalog-anchored / file-verified / worker-identity / replay-verified; no generic "all verified"
- [ ] Pay4VerifiableInference commit/reveal interop; two separately operated workers + verifier; mismatch detected, no badge, no verified-only release
- [ ] Non-Qwencoin stock model under Qwencoin-enabled verification; publish what matched and why
- [ ] Desktop: 2 dissimilar targets packaged (Windows x64 first); TensorFold local backend lane (C:\tf-rocm lanes exist on this box); support matrix from tests
- [ ] UX: Discover/Chat/Library views; "verifying"/"waiting for a seed"/"queued" states; billing opt-in with max+receipt; no account wall

## Stage 4 — Payments (spec §8.4)
- [ ] x402-style adapter (NOT consensus): bind payer/payee/asset/network/amount cap/job ID/expiry/replay protection; desktop signs locally; wallet keys never to workers; onion-only settlement calls or rail disabled
- [ ] Fixed-price bounded job, one existing settlement asset, no internal ledger/coin
- [ ] Reserve → run → signed completion receipt → settle at most once; prepay labeling + refund semantics if no reversible reserve
- [ ] Non-value tests FIRST: duplicate, timeout, cancel, dispute, no double-settlement, ambiguous-streaming reconcile by job ID
- [ ] Two independently operated paid workers E2E; receipts bind exact model+offer
- [ ] iOS checkout = separate gate (App Review rules); do not block desktop/free-iOS/remote-verification on it

## Stage 5 — iPhone (spec §8.5)
- [ ] Native app; Qwen4 "On this iPhone" vs "On the fleet" explicit; remote Qwen4-35B labeled fleet-only
- [ ] Native Qwen4: pinned eligible model/quant + real-device test (quality, peak mem, first token, decode, thermal); if it doesn't fit, remote-only explicit
- [ ] Resumable downloads across suspend/lock, proven on device; UI usable without model; no on-device mining
- [ ] TestFlight and App Store = separate milestones

## Final acceptance (spec §8 close)
- [ ] Fresh user: install → discover unmodified HF entry → verify → seed/reuse correct file → choose local or remote → final answer → see only earned evidence
- [ ] Publish test inputs, version hashes, latency/throughput, failed attempts, explicit non-claims; redact private prompts

## Rules (watchdog: obey these)
- NEVER delete C:\models or any local GGUF/engram (must-keep)
- C: disk 1.9T, ~337G free (83% used) as of 2026-12-11: still prune .zig-cache/zig-out before big builds; never models; watch df before big downloads
- Zig on PATH: export PATH="/c/Users/User/tools/zig-x86_64-windows-0.16.0:$PATH"
- Rebuild before manual testing (stale-binary trap per CLAUDE.md): zig build -Doptimize=ReleaseSafe; test via ./zig-out/bin/carl directly
- Every claim needs real tool output; update NEXT ACTION after every work chunk; check items off as verified
- Do not stop at plans; do not ask questions; fix blockers