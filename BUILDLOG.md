# Carl Fleet — Build Log

Spec: C:/Users/User/AppData/Local/hermes/profiles/ds/attachments/carl-fleet-e2e-spec.md (draft 1, 2026-12-11)
Repo: C:/Users/User/carl-fleet (fork staccDOTsol/carl @ 6839782, v0.3.2; has daemon/api/i2p beyond upstream)
Env: Windows x64. Zig 0.16.0: C:/Users/User/tools/zig-x86_64-windows-0.16.0/zig.exe (bash PATH: /c/Users/User/tools/zig-x86_64-windows-0.16.0)

## NEXT ACTION
Onion-only transport (spec §8.1): kill clearnet discovery defaults in relay.zig/nostr_config.zig/session.zig, add onion rendezvous, build canonical manifest + one onion seed, prove zero clearnet egress.

## Stage 0 — Baseline  ✅ DONE (2026-12-11)
- [x] Clone fork, inventory layout (v0.3.2; src has daemon, api, manager, seeding, i2p_sam/i2p_seed, ws_server)
- [x] Install Zig 0.16.0 (zip → C:/Users/User/tools/zig-x86_64-windows-0.16.0)
- [x] **Linux build: PASS** — `zig build -Doptimize=ReleaseSafe -Dtarget=x86_64-linux-musl` → static ELF x86-64, 22 MB, runs clean under WSL2 (Ubuntu-24.04), full CLI `--help` works
- [x] **Test suite: 317/317 PASS** under WSL2 native filesystem. (One resume_data mtime-granularity test fails only when run from `/mnt/c` — 9P coarse-timestamp artifact, not a real bug; passes 317/317 from native ext4.)
- [ ] carl builds on **Windows x64** — BLOCKED: 7 compile errors. Root cause: connect helpers use raw POSIX libc (`std.c.socket`→`fcntl`→`connect`→`poll`→`getsockopt`); on Windows `std.c.fd_t`=HANDLE but `socket()` returns c_int, and `posix.read`/`setsockopt`/`Sigaction`/`poll` are POSIX-only. `src/windows_compat.zig` scaffolded (Winsock2 ioctlsocket/WSAPoll/recv/send), not yet wired into call sites.
- [ ] Tor installed: SOCKS 9050 + ControlPort 9051 cookie auth (~/.tor/control_auth_cookie)
- [ ] Metainfo audit: supported versions (v1 SHA-1 only — `piece.zig` uses SHA-1; BEP 52 v2 NOT implemented), verdict recorded

## Stage 1 — Transport (spec §8.1)
- [ ] Kill clearnet discovery defaults: relay.zig clearnet-wss fallback, hardcoded public relays, nostr_config defaults
- [ ] Onion-only bootstrap: ≥2 bootstrap onion addresses + trust keys bundled; user-supplied signed bootstrap import without app update
- [ ] Canonical release manifest: versioned, domain-separated bytes; fields provider, repo_id, upstream_revision (immutable git commit id), published_at, mirror_signer, license/redistribution status, sorted entries (path, byte_length, sha256, torrent_descriptor_hash); separate run-profile record; separate discovery record (descriptor hash → seed onions)
- [ ] Manifest validator: reject duplicate paths, case-fold collisions, path traversal, unsupported versions; never treat Hub ETag as SHA-256; mirror-observation digests labeled as such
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
- C: disk ~100% full, ~15G free: clean .zig-cache/zig-out if needed, never models; watch df before big downloads
- Zig on PATH: export PATH="/c/Users/User/tools/zig-x86_64-windows-0.16.0:$PATH"
- Rebuild before manual testing (stale-binary trap per CLAUDE.md): zig build -Doptimize=ReleaseSafe; test via ./zig-out/bin/carl directly
- Every claim needs real tool output; update NEXT ACTION after every work chunk; check items off as verified
- Do not stop at plans; do not ask questions; fix blockers