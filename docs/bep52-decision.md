# BitTorrent v2 / BEP 52 — Implementation Decision

Status: **DECIDED — v1-only. Carl does not claim BEP 52 compatibility.**
Date: 2026-12-12
Scope: metainfo (`.torrent`) parsing/hashing and the peer wire.

## The decision

Carl supports **BEP 3 (v1 metainfo) only**. Every torrent carl creates,
seeds, downloads, and anchors must be a **v1 torrent** (SHA-1 `pieces`).
BEP 52 (v2, SHA-256 `file tree` / Merkle trees) is **not implemented and
not claimed** anywhere in the product, manifests, or docs.

Spec §4 permits exactly this choice: "Audit supported metainfo versions;
add BitTorrent v2 support **or choose a supported implementation before
claiming BEP 52 compatibility**." This file is that chosen, documented
implementation.

## Evidence (audit, 2026-12-11 — BUILDLOG Stage 0)

- `src/piece.zig` hashes pieces with **SHA-1 only** (piece.zig:211,395).
- `src/metainfo.zig` computes `info_hash = SHA-1(raw info dict)` and parses
  `pieces` / `piece length` / `length` / `files` (metainfo.zig:305,360,443,608).
- Zero references to `file tree`, `mtree`, `file_hash`, or v2 metainfo
  anywhere in `src/` (re-verified 2026-12-12; the only `v2` strings are
  `sqlite3_prepare_v2` and unrelated record tags).
- Behavior on non-v1 inputs:
  - **v2-only torrent** (no `pieces` key): parse fails `error.MissingField`
    → **fail closed**, no silent partial handling.
  - **Hybrid v1+v2 torrent** (has `pieces` + `file tree`): parses and works
    **as v1**; the `file tree` key is ignored by the parser and is included
    in the raw info dict that feeds the v1 SHA-1 info-hash (v1-correct).
- Pinned by regression tests in `src/metainfo.zig`
  ("parse hybrid v1+v2 torrent behaves as v1" / "parse v2-only torrent fails
  closed"), added 2026-12-12.

## Consequences (binding)

1. **E2E fixture torrents MUST be v1.** The seed→leech, network-trace, and
   mirror-descriptor pipelines all use v1 no-tracker torrents; keep it that
   way. `carl create` emits v1 only.
2. **Descriptor hashes are v1 info-hashes.** `torrent_descriptor_hash` in
   manifests and mirror descriptors = SHA-1 of the canonical v1 info dict.
   A content SHA-256 is not a torrent info-hash and vice versa (spec §4).
3. **Swarm joining is v1-only.** Two seeds/leechers join the same swarm via
   the v1 info-hash; v2-only peers are out of scope.
4. **No BEP 52 claims in UI, docs, or marketing** until this decision is
   revisited. If a v2 claim is ever needed, it must cite an implementation
   that exists and is tested — never a silent assumption.

## Why v1-only (rationale)

- The carl fork's entire transfer engine (piece hashing, metainfo parse,
  descriptor hashing, manifest/anchor digests) is built on v1 SHA-1; adding
  v2 means Merkle-tree piece picking, dual info-hashes, and a second hashing
  path — a large change to the one layer that is already proven green
  (390 tests, live onion E2E, nettrace-verified zero-clearnet-egress).
- The fleet's own distribution channel (HF catalog mirror → carl seeds)
  controls torrent creation, so v1 torrents are always available; there is
  no ecosystem pressure forcing v2-only torrents.
- Hybrid torrents (the realistic interop case with v2-aware clients) already
  work correctly as v1 — verified above — so hybrid seeds can still join
  v1-only swarms.

## Migration path (if v2 is ever required)

1. Add `file tree` parsing + Merkle root computation to `metainfo.zig`
   (SHA-256; piece hashes per BEP 52 §"File Tree").
2. Add v2 piece validation to `piece.zig` (Merkle proof verification),
   keeping v1 SHA-1 path intact.
3. Dual info-hash identity: v1 SHA-1 + v2 SHA-256; manifest/anchor schema
   version bump (`carl/manifest-envelope/v2`) with both hashes recorded.
4. Update descriptors, run-profile binding, and E2E fixtures as a single
   explicit stage item — never mixed into unrelated work.

## See also

- BEP 52: https://github.com/bittorrent/bittorrent.org/blob/master/beps/bep_0052.rst
- BUILDLOG.md Stage 0 metainfo audit line; this line in Stage 1.