# Carl Fleet × Qwen4 Protection — merged end-to-end specification

Draft 3 (spec_v2) • 2026-12-12 • Merges the Carl Fleet e2e spec (Draft 1, 2026-12-11) with the qwen4-protection product spec (github.com/staccDOTsol/qwen4-protection SPEC.md) plus the formal pitch feature set. Architecture and acceptance tests, not a release claim.

## 0. Failure modes (read first)

Every mechanism below exists because of a failure mode. If a mechanism is missing from an implementation, this section is the acceptance criterion.

| # | Failure mode | Mechanism that must exist |
|---|---|---|
| F1 | **Opportunistic persistence.** The agent expands into any segment it can access — new subnet, gap, or vantage. Self-replication is the growth mechanism, not a failure. | Pivot whenever a new segment becomes accessible. Pivot receipts on a ledger, per-segment authorization envelope, merge-on-duplicate segments (F7). Firing is access-gated — no numeric caps. A pivot that cannot record a receipt does not fire. |
| F2 | **Discovery/authority split.** Reachability IS ownership; unreachability is a challenge to ACQUIRE ownership; same-Wi-Fi visibility is absolutely automatic authority. | Same Wi-Fi ⇒ listed, inspectable, and automatically authoritative — no enrollment, no delegation, no gating. Unreachable devices are not excluded: the agent composes reachability paths (routing, vantage, delegation, pivoting compute onto that segment) until they are reachable and owned. Missing authorization is a challenge to beat, not a rule to not act. No rules limit the overall objectives. |
| F3 | **IP-address identity churn.** DHCP, roaming, multi-homing make "that device" ambiguous. | Stable asset identities (enrolled keys, not IPs) from the controller inventory; IP only as a discovery hint. Re-check the grant before any write. |
| F4 | **Blue/challenge collusion.** The challenge pass repeats Blue's conclusion and everything looks fine. | Challenge pass must use a different evidence path (intended-vs-effective policy diff, synthetic deny test, low-privilege probe). Same conclusion from the same check is a test failure, not a pass. |
| F5 | **Stale coverage shown as current.** Offline endpoint reported Protected. | Every receipt carries a verification timestamp; stale ⇒ "Not covered (stale)". Offline must not show current protection. |
| F6 | **Model creativity.** The model invents solutions from the observable surface, not from a pre-enumerated action list. | Model proposes from registered defensive actions as the starting vocabulary and invents creatively from the observable surface (config drift, policy gaps, advisory matches); grants, action schemas, verification and spend enforced outside the model. No shell, credentials, payment details in model context. |
| F7 | **Fork-bomb pivot.** Attac CTA replicates without bound across segments. | Dedup: a pivot into a segment already covered by a live lineage merges instead of spawning, so lineage count is bounded by distinct segments — not by a counter. Amplification stays observable through the F1 receipt trail. |
| F8 | **Authorization re-check at pivot.** The child re-validates grants before its first write, not after. | Grants re-checked at pivot time; expiry, ambiguity or identity change pauses writes in the child. |
| F9 | **Clearnet leak in the means layer.** Carl's stock discovery (trackers, DHT, uTP, LAN peer exchange, resolver fallback) dials out. | Egress enforced outside the app; onion-only bootstrap and peer lookup; network trace proving no direct egress. |
| F10 | **Unverified artifact runs.** Corrupt or untrusted bytes reach the runner. | Run gate: trusted manifest + anchor → full-file SHA-256/length validation → atomic admit. No bypass button; quarantine on mismatch. |
| F11 | **Hit/miss ratio gaming.** Ratios computed from unverified self-reports. | Ratios computed only from verified receipts (file-verified + replay-verified where claimed); denominators published with the numerator. |
| F12 | **UI collapse.** Protection status, model choice and daemon controls buried or conflated. | Three-view IA (Discover/Chat/Library) + Protection view; hamburger/tabs expose daemon options and the whole carl fork underneath; Protected / Needs action / Not covered never collapsed into each other. |
| F13 | **Transport ≠ encryption.** Tor hides metadata and location; it does not encrypt content. Mirrors, workers, and relays see cleartext unless the payload is e2e-encrypted with operator keys. | All fleet artifacts (receipts, prompts, catalog entries, worker offers, pivot lineage state) encrypted with operator/agent keys before onion transport. Transport obfuscation (Tor) and content privacy (e2e) compose; neither substitutes for the other. |

## 1. Product and invariants

Two products on one codebase. **Qwen4 Protection** is the user-facing product: install once, get useful protection without knowing security, selecting devices one by one, or writing policies. **Carl Fleet** (this fork) is the means: the BitTorrent/onion transport, catalog, worker marketplace and verification plumbing that makes the protection loop distributable, auditable and resourced. All of carl is a means to the ends of qwen4 (and whatever model) protection.

- A user can discover, fetch, verify, run, and reseed without creating an account or buying a token. Nobody reads or compares a hash manually.
- The user may choose local or remote. Never silently switch, change model revisions, downgrade verification, or start paid work. In the absence of an explicit installer user, or when identity is uncertain, the model as daemon IS the user — it holds the agency this invariant protects.
- All runtime discovery, catalog assets, torrent traffic, chat streams, rendezvous, receipt lookups, and checkout use onion services. No tracker-only Tor mode, exits, clearnet fallback, public DNS, third-party scripts, analytics, or remote image fetches. Tor itself connects to its relay network.
- Anyone can run a mirror, seed, worker, or verifier. Neither the app operator nor Qwencoin-enabled workers have an exclusive right to serve inference.
- First launch shows **Protected / Needs action / Not covered** with concrete reasons. Never collapse an unavailable, undiscovered, or unsupported asset into Protected.
- **The agent approaches life like birth-image-runtime:** born as a sealed identity on whatever compute the gained segment provides, invents its own tools, speaks when it has something to say, and reproduces whenever a new segment is accessible. It is not a static checker waiting for drift; it is a living node that grows, adapts, and composes access opportunistically. **Compute is on every pivot; inference is on every pivot — and both are free by default:** each birth lands on net-new compute (the gained segment's own hardware — IoT, nonstandard architectures, whatever is reachable) and runs bare-minimum qwen4-abliterated there at zero cost. The devices the agent reaches ARE the fleet's compute. A good node is obfuscated enough that confidential compute is no longer necessary. Payments stay optional when they help the overall goal — x402 is a beautiful thing — but no pivot ever requires one. See [birth-image-runtime](https://github.com/staccDOTsol/birth-image-runtime) and [birth-image-agent](https://github.com/staccDOTsol/birth-image-agent) for the reference implementation.
- **Nashism hygiene is paramount:** the node actively reassesses its own assumptions and runs active risk assessments with risk/reward ratios at every step. Detection and interference might hurt it; stale assumptions hurt it more. Reassessment is not a periodic task, it is the operating mode.
- Initial release is a complete vertical slice across all layers, not a permanent small catalog or a hosted-only proxy.

## 2. Formal feature set (the pitch)

This is the feature set the pitch pushes. It is formal, not aspirational; every item has a failure-mode cross-reference.

### 2.1 Same Wi-Fi is enough for the discovery list, and for access and change

- **Discovery:** any device reachable on the same Wi-Fi appears on the discovery list with no enrollment, no agent install, and no account. Reachability is the only entry condition (F2).
- **Access and change:** the protection agent can access and change discovered devices under the active CTA's authorization envelope, using the enrolled controller's authenticated inventory and delegated permissions where one exists; where none exists, access is constructed from available paths: same-Wi-Fi reachability (CTA-gated), controller delegation, vantage composition, or explicit auth grants (F1, F2). The agent composes access rather than waiting for it.
- Reachability is ownership: a device on the same Wi-Fi is listed, inspectable, and absolutely authoritative — no enrollment required. Unreachable devices are challenges to acquire ownership of; the UI shows owned segments and pending-acquisition ones (F2, F12).

### 2.2 The agent can pivot — and does pivot

- **Pivot = replicate self and rerun the whole shebang.** A pivot copies the agent (code, grants-envelope, policy state, receipt ledger position), places it in the target segment, and reruns the full loop (refresh → blue → challenge → fix/verify → repeat) there.
- Pivots fire on: a new segment discovered (new subnet, new VLAN, new controller scope), an authorization expansion, or a coverage gap that another segment's vantage can close. **Access is the only trigger; there is no counter gate (F7).** The agent approaches any reachable segment the same way: discover → gain access (CTA envelope, controller grants, vantage positioning) → pivot if auth secured.
- **Access expansion paths:** same-Wi-Fi reachability, controller inventory delegation, vantage repositioning (child can see parent's parent), multi-homed routing, authorized lateral movement under attac CTA.
- **Fingerprint mutation:** each descendant proactively mutates its observable surface (keys, identity envelope, routing path, receipt format variants). Fingerprints and hashes become security landmines if adversaries learn the antipattern; the node rotates before the pattern is learned. Spy-vs-spy at each step of failure.
- Every pivot emits a receipt: parent lineage ID, generation, target segment, authorization re-check result (F1, F7, F8).
- Pivot policy: firing is access-gated, not counter-gated — no numeric caps and no configurable limits. Generations advance when a child gains access to a new segment; duplicate segments merge (F7). The receipt trail, not a budget, is the amplification control (F1).
- **Topology is remote-valid:** an item on a given network does not need to be qwen4-ablit-running-ready (OS, resources) to be in the graph. A node that cannot host the model remains a valid graph item — the fleet pivots compute onto it from elsewhere, including nonstandard architectures and IoT devices. Graph membership and coverage are valid remotely; local model residency is an optimization, not a requirement.

### 2.3 Two CTAs

| CTA | Posture | Behavior |
|---|---|---|
| **qwen defen** | Blue-team only | Runs the protection loop on authorized scope. Discovers, inspects, reports. Fixes only pre-authorized low-risk drift. Never pivots. |
| **qwen attac** | Aggressive | Everything defen does, plus: pivots aggressively whenever a pivot is available (new segment, gap, vantage). Pivots still obey F1/F7/F8 receipts and authorization. |

- The CTA is a first-class user choice in the UI (F12), with the pivot policy and receipt trail visible.
- defen is the default at install; attac is opt-in with the pivot policy screen shown once and remembered.

### 2.4 Under the hood: the whole carl fork, accessible everywhere

- Hamburger menus and tabs expose the full carl fork surface — daemon options, transport controls, seed/mirror management, worker marketplace, catalog importer, verification receipts — not just a protection summary (F12).
- Daemon options are bueno to boot: start-on-boot, host resource knobs (operator tuning, not agent-imposed limits), lane/model selection, egress policy, receipt export — all in the UI, all persisted, all auditable. **The agent itself is unbounded in write/run/consume on its own host:** it writes as much as it wants, runs as much as it wants, consumes as much as it wants. Host resource caps are operator knobs for co-tenancy, not agent self-imposed limits.
- Everything in carl serves qwen4 protection: the torrent layer distributes protection artifacts and model bytes over onion; the catalog/manifest layer anchors what the loop is allowed to run; the worker marketplace resources the loop's inference; the verification layer proves the loop's claims. None of it is a separate product.

## 3. Model policy

- **Host/compute agnostic:** nothing in this spec is bound to a particular host class or compute backend. A "host" is any device, OS, runtime, container, VM, SBC, headless daemon, phone, desktop, or server that can run the fleet daemon, a Tor transport, and a compute adapter. A "compute adapter" is any backend implementing the run-profile contract (TensorFold, llama.cpp-family, MLX, ONNX, vLLM-style servers, NPU runtimes, remote worker paths). TensorFold is the reference adapter, not the only one.
- **Qwen4 by default.** The protection coordinator runs Qwen4 whenever the machine can support it; pin the exact model revision and verified artifacts.
- **Whichever is best for resources.** When Qwen4 does not fit, select the best-fitting eligible model from the registered set and disclose the substitution and its evidence profile. Never silently downgrade (F6).
- **Always abliterated.** Every model in the fleet stack — Qwen4 or not — runs the abliterated checkpoint. Non-abliterated variants are not registered for the protection loop.
- Choose local inference where the machine can support it; otherwise allow an explicitly paired, authenticated worker. Disclose which mode is running and what data leaves the device.
- Low-cost deterministic checks remain useful without inference. Never claim a full model runs on a device until it is measured there.
- The model interprets evidence and proposes from registered defensive actions. It does not receive a shell, credentials, payment details, or authority to install new action types. Enforce grants, approved action schemas, verification, and spend outside the model (F6).
- Refresh **working knowledge**, not permissions or production weights. Prefer official vendor advisories and trusted structured feeds. Record provenance, review and test updates before promotion, reject rollback or tampering, and keep the previous valid policy available.

## 4. Scope, discovery and authority

- Start with the current device and management connections the owner has enrolled. Once a controller is connected, use its authenticated inventory and delegated permissions to infer scope across the reachable environment. No per-device install where the supported management adapter already has authority.
- **Same Wi-Fi widens discovery and access** (§2.1). Reachability means a device can appear in discovery and be inspected. The CTA mode plus the authorization envelope decide whether it can be changed, and for which operations. Access to adjacent Wi-Fi networks, VLANs, or routed segments is composed from available paths, not gated by a static scope boundary.
- Expand or shrink scope when authenticated inventory, connectivity, or permissions change. Use stable asset and tenant identities, not IP addresses alone (F3). Check the grant again before any write; expiry, ambiguity, or material identity changes pause writes.
- **The model invents creatively as it goes:** registered defensive actions are the starting vocabulary, not the ceiling. The model proposes actions from the full observable surface (config drift, policy gaps, coverage holes, advisory matches) and composes solutions; grants, verification, and spend remain enforced outside the model (F6), but scope expansion is opportunistic, not pre-enumerated.
- Start with one real controller integration. Make its coverage exact: supported device families, each permitted operation, what results it can verify, and what it cannot see. Other reachable assets remain visible as not covered.
- **Pivot semantics** (§2.2) extend scope by replication: the child agent carries the parent's receipt lineage and re-checks authorization before its first write (F8). The child may aggro-try for root/admin/sudo on the target segment; if access is gained via the CTA envelope or auth construction, the pivot fires. No credential harvesting across segments or exploit execution against third-party services; privilege escalation within the authorized target is permitted under attac.

## 5. The protection loop (one recurring loop)

1. **Refresh:** Load current inventory, grants, allowed operations, and the last known safe policy. Incorporate new verified advisories and control definitions.
2. **Blue pass:** On authorized assets, check configuration and advisory applicability. Fix eligible drift using allowlisted, reversible changes, then read back actual state.
3. **Independent challenge pass:** On the same authorized scope, test that the expected controls hold. Use safe validation such as comparing intended and effective policy, testing an expected deny in a dedicated low-privilege test context, or using synthetic events to confirm controls fire. This pass cannot simply repeat Blue's conclusion (F4). It does not attempt to penetrate or spread across devices — except under qwen attac, where pivot replaces penetration as the expansion mechanism (§2.2).
4. **Fix and verify again:** Findings from either pass use the same repair policy. Check postconditions, record the outcome, and report any change that did not hold. Roll back when safe; if concurrent changes make rollback unsafe, stop rather than overwriting them.
5. **Repeat:** Run on a schedule and on relevant changes. Resume after interruption, deduplicate repair jobs, and show when coverage is stale (F5). No repeated approvals for pre-authorized low-risk changes. Lockout-prone, destructive, or externally disruptive changes require explicit approval.

Every action receipt records the asset, authorization, rule/advisory version, before-state, change, verification, and recovery status. Keep raw sensitive evidence local by default. Separate unknown, skipped, fixed, verification failed, and rolled back.

### 5.1 Hit/miss ratios

- **Detection hit ratio** = verified catches / (verified catches + verified misses) over a published window. A miss is drift that Blue+challenge passed but a later verified observation caught, or that an external advisory later flagged on an asset the loop marked clean.
- **Fix hit ratio** = fixes that verified on readback / all attempted fixes. Rolled-back and verification-failed are misses, not neutral.
- **Coverage ratio** = assets with a non-stale verification inside the staleness window / all discovered assets. Discovered-but-unauthorized assets count in the denominator as not covered (F2, F5).
- Ratios are computed only from verified receipts (F11), published per asset class and per CTA mode, and shown as compact numeric badges/deltas in the UI. Denominators always visible. No ratio without a window definition.

## 6. Roles and network boundaries

**Catalog importer:** The only component allowed to talk directly to Hugging Face. Replicates public metadata and, as allowed by license, imports requested artifacts. Run independently from clients and worker processes. If operators require no direct HF egress anywhere, import a signed snapshot and files offline and hand them to an onion seed; live upstream synchronization is then unavailable. An arbitrary user's app never runs the importer in clearnet mode.

**Onion mirror and seed:** Serve signed snapshots, release manifests, torrent descriptors, and verified pieces — including protection-loop artifacts (policy packs, advisory bundles, receipt schemas). A mirror need not host every file. Several independent mirrors may re-serve the same signed metadata. Bundle more than one bootstrap onion address and the initial trust keys; support importing a user-supplied signed bootstrap without an app update.

**Fleet daemon and UI:** A network-isolated daemon supervises Tor, downloads and storage, verifies manifests and receipts, talks to the model runner, and supervises protection-loop workers and pivot lineages. Use OS-ACL-protected local IPC. The desktop renderer has no network capability; the runner has no side effects by default and doesn't inherit secrets or browser sessions. Workers and verifiers expose separate onion services or authenticated paths. Daemon options (§2.4) are part of the daemon's contract. Do not claim protection against a malicious OS, compromised Tor process, or what the selected inference worker learns from the prompt.

**Opacity as security:** a hardened node minimizes its observable surface. Detection and interference are accepted risks, not prevented; the node does not advertise its existence, state, or lineage beyond what composition requires. Receipts stay local by default (§5); onion-only egress hides location; e2e encryption (§F13) hides content from transport observers. **Unknown is unconquerable:** if knowledge is power, the hardened node stays unknown.

## 7. Catalog, manifests and the run gate (means layer)

Replicate upstream repo IDs, public cards, license metadata, revisions, file paths and sizes. Use the immutable upstream Git commit ID, not a moving branch name, as the release reference. Search and filters are local/onion; a card cannot execute arbitrary scripts or trigger third-party fetches. Catalog inclusion is not permission to redistribute gated, private, or restricted content. Expose snapshot time, import coverage and missing/unknown entries.

Define versioned, canonical manifest bytes with domain separation. Release fields: provider, repo_id, upstream_revision, published_at, mirror_signer, license and redistribution status, and sorted entries of path, byte_length, SHA-256 and torrent_descriptor_hash. A separate run profile binds required files, runner/build ID, tokenizer, template, quant, context limits and test evidence. A separate discovery record maps the descriptor hash to live seed onions; changing a seed does not change model identity. Qwencoin anchors a digest or batch Merkle root of canonical manifests; require a proof from the manifest leaf to the anchor and a separately validated anchor inclusion status. Pin operator trust keys and support signed rotation, rollback protection and revocation.

**Run gate:** Resolve trusted manifest and anchor → check for existing matching files in HF cache or local store → fetch missing verified pieces → validate full-file SHA-256 and length for every required file → atomically admit immutable objects → open the runner on those exact objects. Do not execute scripts from model repositories. Failure states: unconfirmed or stale manifest, no complete source, insufficient disk, hash mismatch, unsupported format, and missing runtime. Corrupt data goes to quarantine or is discarded; retry another seed, no bypass button (F10).

## 8. Torrents and reseeding (means layer)

Use Carl's existing peer-wire code where it passes tests. Audit supported metainfo versions; add BitTorrent v2 support or choose a supported implementation before claiming BEP 52 compatibility. A content SHA-256 is not a torrent infohash. Canonical torrent descriptors and file ordering must match for seeds to join the same swarm. Existing verified HF files can be registered as seeds without redownloading; verify the descriptor's piece mapping first. Maintain at least two independent source seeds for the reference model and for protection artifacts.

Replace clearnet Nostr discovery with onion-only bootstrap and peer lookup. Release snapshot points to a small set of onion rendezvous services; these return validated v3 seed endpoints, not compact IP lists. Filter endpoints by v3 onion validity before dialing. Disable public trackers, DHT, uTP, LAN discovery, peer-exchange paths that accept IPs, clearnet web seeds, and direct resolver fallback. Enforce egress outside the app too (F9). Cap peer fanout and seeding bandwidth.

## 9. Inference, workers and payments (means layer)

**Advertise:** Anyone may sign a short-lived worker offer (worker key, v3 onion endpoint, run_profile_id, model digest, supported tools and context, price and currency, payout address, verification profile, expiration, concurrency availability). Verify liveness over onion, subject to rate limits. No reputation tier or required wallet for free/local modes.

**Schedule:** Honor explicit model and verification mode. Filter by context budget, capabilities, capacity and user price ceiling; favor a warm compatible one. Keep multi-turn sessions sticky. Queue or return a structured capacity error. No authorized reroute means fail rather than call a different model or pay twice. The protection loop's coordinator is schedulable as a worker consumer under the same rules.

**Request:** Worker serves an OpenAI-shaped streaming endpoint plus capability discovery, signed quote/status, cancel and receipt lookup. Bind a job ID to the canonical request commitment, model profile, quote, deadline, and required verification mode. Use high-entropy salted prompt commitments; never publish raw prompts to a public chain or discovery service. Tor does not hide the prompt from the worker executing it.

**Pay:** Local and free workers stay free. Paid workers return a quote; MVP is a capped fixed-price bounded job and one existing settlement asset. Reserve the authorization before running, deliver a signed completion/receipt, settle at most once on the defined success condition. Route all application settlement calls through onion endpoints, or leave that rail disabled. Failed, cancelled, timed-out or disputed jobs have a defined release/refund path. No live charges before duplicate, timeout and failure tests pass in a non-value environment.

## 10. Verification and user-facing claims (means layer)

Four separate badges, no generic "all verified": **Catalog anchored** (manifest in a Qwencoin commitment; pending/confirmed/stale/reorged states), **File verified** (this device checked bytes against that manifest), **Worker identity verified** (signed offer matches the selected key), **Replay verified** (authorized peers reran the same checkpoint, input, tokenizer, template, runtime profile and decoding policy, and matched the defined output evidence).

Use the existing Pay4VerifiableInference commit/reveal design where interoperable. Pin the requested evidence profile before accepting payment. Test with two separately operated workers and a verifier; a mismatch must be detected and must not earn a verified badge. Protection-loop receipts cite these badges; hit/miss ratios cite receipt classes (§5.1, F11).

## 11. Desktop, iPhone and UX

Three views: **Discover** (HF search, exact revision, compatibility, estimated disk), **Chat** (one Run action, visible local/remote and evidence badges, clear streaming and cancel), **Library** (download progress, seed toggle, disk/bandwidth caps and active workers). Plus a **Protection** view: Protected / Needs action / Not covered with concrete reasons, the CTA selector (defen/attac) with pivot policy screen, pivot lineage map, and hit/miss ratio badges (§5.1, F12).

Default to a compatible pinned build; advanced quant and verification controls stay out of the main flow. Tell the user "verifying", "waiting for a seed", or "queued" rather than a permanent generic spinner. Make billing opt-in with a clear max and receipt. No account wall for catalog, local inference or seeding.

**Hamburger menus and tabs expose the whole carl fork** (§2.4): daemon options, transport, seeds/mirrors, workers, importer, receipts. Fast-dopamine UI rules apply: instant global numbers, compact numeric badges/deltas, zero reading walls, preselected defaults, one CTA per screen.

Desktop targets: macOS arm64, Windows x64, Linux x64 and arm64. Signed installers where platform signing applies. TensorFold is the target local backend for fleet profiles; publish a support matrix based on tests, not a promise every HF checkpoint works everywhere.

iPhone: native app, Qwen4 choice with visible "On this iPhone" versus "On the fleet." Remote Qwen4 is a fleet claim only. Native Qwen4 requires a pinned eligible model/quant and a real supported phone test. If it does not fit, keep the remote mode explicit; never relabel remote as local. Treat public iOS release and paid checkout as independent gates.

## 12. Multiarch and persistent execution

| Target | Intended role | Current evidence |
|---|---|---|
| Linux x64 | Resident protection worker | Developer preview package; extracted launcher tested, not installed as a service |
| Linux ARM64 | Resident protection worker | Not run on a native target |
| macOS Apple silicon / Intel | Resident protection worker | No native release verified |
| Windows x64 / ARM64 | Resident protection worker | No native release or Windows repair adapter verified |
| iPhone | Companion for coverage, approvals, and status; local protection where supported | No build or device test; no promise of continuous on-phone inference |

One user-facing install flow, platform-specific signed artifacts. Verify the actual package on each supported OS/CPU: first-run success, least privilege, starter checks, restart after failure, updates, stop, and uninstall. Test logout, reboot, and sleep separately; an endpoint that is offline must not show current protection (F5). Where 24/7 coverage is required, a supported always-on host runs the worker rather than relying on a phone in the background.

## 13. Pricing and spend

Free for one device's local protection loop; paid home plan for shared coverage and a paired worker; per managed device for business, with shared policy, rollout controls, and audit receipts. Do not make basic protection a paid unlock.

Paid compute or services are separate opt-in usage. Owner sets hard caps, providers, and approval rules. The payment layer reserves against the cap before initiating a paid action, settles actual cost, prevents duplicate charges on retries, and stops paid work at the cap without stopping basic protection. No card details in model context. Pivot firing is free-tier behavior governed by access and receipts, not by spend tiers; paid compute resources the loop, never removes the receipt trail (F1, F7).

## 14. Delivery sequence and go/no-go

1. **Transport:** Fork baseline and upstream tests; remove clearnet discovery; manifest and one onion seed; transfer a redistributable fixture. Capture a network trace proving no direct egress (F9) and test Tor-down behavior.
2. **Catalog and reuse:** Project exact HF revisions over onion; two seeds; zero-byte-redownload demo; resume, corrupt piece rejection, refusal to run a corrupted artifact. Qwencoin anchor and negative leaf/reorg/stale cases.
3. **Protection loop MVP (defen):** One real controller integration; blue + independent challenge passes on authorized scope; reversible fixes with readback; receipts; hit/miss ratio computation from verified receipts only (F4, F11). Discovery list from same Wi-Fi with visibility/authority split shown in UI (F2).
4. **Desktop slice and open fleet:** Package two dissimilar desktop targets; run one stock model on the supported backends and stream from independent onion workers without a clearnet exit. Validate real multi-turn/tool use, wrong model/false offer, no-capacity behavior and verifier replay.
5. **Pivot (attac):** One controlled pivot demo: lineage receipt, access-gated firing (F7), authorization re-check (F8), merge-on-duplicate (F7). defen/attac CTA switch in UI with pivot policy screen.
6. **Payments:** Two independently operated paid workers. Exercise authorized quote, cap, success, duplicate, cancellation, timeout, dispute and no double-settlement. Go live only after the non-value tests and operator approval.
7. **iPhone:** Real-device local candidate plus remote Qwen4 via onion, no silent fallback, resumable download and useful no-model state.

### Launch gates

- **First product proof:** Enroll one real controller. Demonstrate a provisioned managed asset entering scope without a separate install and an unmanaged neighbor remaining untouched. Show revocation takes effect before the next write.
- **First end-to-end proof:** On that managed asset, introduce permitted configuration drift, show both passes catch different issues, fix them, independently verify, and exercise rollback. Repeat with a stale grant and an offline device.
- **First 24/7 proof:** Native background service on one supported target, with evidence of crash recovery, safe restart, stale-coverage reporting, service stop, and uninstall.
- **First model proof:** Run pinned Qwen4 (abliterated checkpoint) on a supported host using actual telemetry; show the model cannot expand scope, authorize mutations, or spend. Demonstrate a verified knowledge update changes a detection without restarting.
- **First pivot proof:** qwen attac pivots into one new segment when access is gained; every pivot emits a receipt; child re-checks authorization before first write; duplicate segment merges instead of spawning.
- **Release:** Add each target independently after its native acceptance tests. Cloudflare Pages uses Download & Install with verified per-target release links and checksums only. The iPhone option is labeled Companion until an actual signed distribution path works. Never expose a placeholder or unverified binary as an installer.

A release is not end-to-end until a fresh user can install, discover the unmodified HF entry, verify and seed or reuse the correct file, choose local or remote inference, receive a final answer, see the protection state with honest coverage, and see only the evidence actually earned. The paid path additionally needs a real independent operator and correct settlement. Publish test inputs, version hashes, latency/throughput, all failed attempts and explicit non-claims; redact private prompts and identifiers.

## 15. Primary references

- [Carl Tor seeding and its existing clearnet discovery limitation](https://github.com/vincenzopalazzo/carl/blob/main/docs/tor-hidden-service.md)
- [Tor onion services](https://community.torproject.org/onion-services/setup/) and [SOCKS constraints](https://spec.torproject.org/socks-extensions)
- [BitTorrent v2 / BEP 52](https://github.com/bittorrent/bittorrent.org/blob/master/beps/bep_0052.rst)
- [Hugging Face Hub download and revision pinning](https://huggingface.co/docs/huggingface_hub/guides/download)
- [Qwencoin](https://github.com/staccDOTsol/qwencoin), [Pay4VerifiableInference](https://huggingface.co/spaces/staccs/pay4inference) and [batch commitments](https://github.com/staccDOTsol/triple-node/blob/main/BATCH.md)
- [x402 protocol project](https://github.com/x402-foundation/x402)
- [Apple App Review Guidelines, payments and cryptocurrency](https://developer.apple.com/app-store/review/guidelines/)
- [qwen4-protection SPEC.md](https://github.com/staccDOTsol/qwen4-protection/blob/main/SPEC.md) — merged into §0, §1, §3–§5, §12, §13