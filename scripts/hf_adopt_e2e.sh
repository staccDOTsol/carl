#!/bin/bash
# carl hf-adopt E2E (spec S3, Stage 2 line 35): ZERO-REDOWNLOAD REUSE.
# Adopt existing verified HF cache bytes (HF layout:
# <cache>/models--<org>--<name>/snapshots/<rev>/<path>) into the
# content-addressed object store; the mutable cache path is verified, never
# mutated. run-gate then admits the objects with NO fetch source.
#
# Positive: hf-adopt adopted=1, object sha256 == fixture, admission record
#           source=hf-cache, HF_ADOPT_OK; rerun already=1 (idempotent);
#           run-gate (no --source) RUN_GATE_OK adopted=1 fetched=0;
#           cache file bytes untouched.
# Negative: corrupt cache bytes   -> rc 1, corrupt=1, object never admitted
#           missing cache file    -> rc 0, missing=1 (run-gate fetches later)
#           trust rec not pinning -> rc 1 (UntrustedSigner)
#           tampered envelope     -> rc 1 (FAIL reported)
#
# Fixtures reused from the mirror/anchor E2E world:
#   /root/mirror-e2e/manifest.btr  raw v2-schema manifest (signer b3cd6980...)
#   /root/mirror-e2e/fixture.txt   payload bytes (110592 B)
#   /root/mirror-e2e/mirror-sk.hex mirror signing key
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
M=/root/mirror-e2e
W=/root/hf-adopt-e2e
BSK=/root/carl-fleet/.operator-keys/bootstrap-signer.hex
H=2000          # anchor record height
HEAD=$((H+10))  # gate head height (>= block_ref + required_depth 6)

rm -rf "$W" && mkdir -p "$W"
fail=0
note() { printf '%s\n' "$*"; }
chk() { # chk <desc> <expected> <actual>
  if [ "$2" = "$3" ]; then note "PASS: $1"; else note "FAIL: $1 (expected $2 got $3)"; fail=1; fi
}

# ---------- 0. payload must match the manifest digest -----------------------
FSHA=$(sha256sum "$M/fixture.txt" | cut -d' ' -f1)
note "fixture sha256: $FSHA"

# ---------- 1. trust record pinning the mirror signer -----------------------
MIRROR_PK=$("$CARL" trust-gen --sk "$M/mirror-sk.hex" --out "$W/probe.btr" 2>/dev/null \
  | awk '/^signer:/ {print $2}')
chk "mirror pk derived (b3cd6980...)" "b3cd6980" "${MIRROR_PK:0:8}"
"$CARL" trust-gen --sk "$BSK" --add-key "$MIRROR_PK" --out "$W/gate-trust.btr" > "$W/gate-trust.out" 2>&1
chk "gate trust record minted" "0" "$?"
"$CARL" trust-gen --sk-out "$W/rand-sk.hex" --out "$W/neg-trust.btr" > "$W/neg-trust.out" 2>&1
chk "neg trust record minted" "0" "$?"

# ---------- 2. anchor root / record / proof (run-gate needs confirmed) ------
ROOT_HEX=$("$CARL" anchor-root "$M/manifest.btr" --out "$W/root.btr" 2>/dev/null \
  | awk '/^root:/ {print $2}')
chk "anchor root built (root hex parsed)" "64" "${#ROOT_HEX}"
"$CARL" anchor-record --root "$ROOT_HEX" --leaves 1 --network testnet3 \
  --block-ref "$H" --block-id "$ROOT_HEX" --anchored-at 1797073900 \
  --required-depth 6 --sk "$M/mirror-sk.hex" --out "$W/rec.btr" > "$W/rec.out" 2>&1
chk "anchor record minted" "0" "$?"
"$CARL" anchor-proof "$M/manifest.btr" --index 0 --out "$W/proof0.btr" > "$W/proof.out" 2>&1
chk "anchor proof extracted" "0" "$?"
"$CARL" anchor-check "$W/rec.btr" "$W/proof0.btr" --head-height "$HEAD" > "$W/check.out" 2>&1
chk "anchor-check says confirmed" "0" "$?"

# ---------- 3. fresh mirror store -> signed envelope + repo facts -----------
"$CARL" mirror init "$M/manifest.btr" --store "$W/mstore" --sk "$M/mirror-sk.hex" \
  > "$W/init.json" 2>&1
chk "mirror init rc=0" "0" "$?"
ENV="$W/mstore/manifest.btr"
[ -s "$ENV" ] && note "PASS: signed envelope on disk" || { note "FAIL: no envelope"; fail=1; }
REV=$(python3 -c "import json;print(json.load(open('$W/init.json'))['upstream_revision'])")
REPO=$(python3 -c "import json;print(json.load(open('$W/init.json'))['repo_id'])")
chk "repo_id parsed" "fixture/e2e-payload" "$REPO"
chk "upstream_revision is 40-hex" "40" "${#REV}"

# ---------- 4. HF cache layout holding the verified bytes -------------------
CACHESNAP="$W/cache/models--${REPO//\//--}/snapshots/$REV"
mkdir -p "$CACHESNAP"
cp "$M/fixture.txt" "$CACHESNAP/fixture.txt"
CACHE_SHA_BEFORE=$(sha256sum "$CACHESNAP/fixture.txt" | cut -d' ' -f1)
chk "cache payload sha == manifest fixture" "$FSHA" "$CACHE_SHA_BEFORE"

# ---------- 5. positive: adopt cache bytes into the object store ------------
"$CARL" hf-adopt --manifest "$ENV" --cache "$W/cache" --store "$W/store" \
  --trust-record "$W/gate-trust.btr" > "$W/adopt.out" 2>&1; RC=$?
chk "hf-adopt rc=0" "0" "$RC"
grep -q "HF_ADOPT_OK" "$W/adopt.out" && note "PASS: HF_ADOPT_OK printed" \
  || { note "FAIL: no HF_ADOPT_OK"; cat "$W/adopt.out"; fail=1; }
grep -q "adopted=1" "$W/adopt.out" && note "PASS: adopted=1" \
  || { note "FAIL: adopt counts"; grep gate: "$W/adopt.out"; fail=1; }
OBJ="$W/store/objects/$FSHA"
[ -f "$OBJ" ] && note "PASS: object admitted at objects/$FSHA" || { note "FAIL: object missing"; ls -R "$W/store" 2>/dev/null; fail=1; }
[ -f "$OBJ" ] && chk "object bytes == fixture" "$FSHA" "$(sha256sum "$OBJ" | cut -d' ' -f1)"
grep -qa "hf-cache" "$W/store/admissions/$FSHA" 2>/dev/null \
  && note "PASS: admission record source=hf-cache" || { note "FAIL: admission source"; fail=1; }
CACHE_SHA_AFTER=$(sha256sum "$CACHESNAP/fixture.txt" | cut -d' ' -f1)
chk "cache file untouched (mutable path never written)" "$CACHE_SHA_BEFORE" "$CACHE_SHA_AFTER"

# ---------- 6. idempotence: rerun says already ------------------------------
"$CARL" hf-adopt --manifest "$ENV" --cache "$W/cache" --store "$W/store" \
  --trust-record "$W/gate-trust.btr" > "$W/adopt2.out" 2>&1; RC=$?
chk "hf-adopt rerun rc=0" "0" "$RC"
grep -q "already=1" "$W/adopt2.out" && note "PASS: rerun already=1 (re-verified, no re-copy)" \
  || { note "FAIL: rerun counts"; grep gate: "$W/adopt2.out"; fail=1; }
grep -q "adopted=0" "$W/adopt2.out" && note "PASS: rerun adopted=0" || { note "FAIL: rerun adopted"; fail=1; }

# ---------- 7. ZERO-REDOWNLOAD: run-gate admits from store, no --source -----
"$CARL" run-gate --manifest "$ENV" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --store "$W/store" --trust-record "$W/gate-trust.btr" \
  > "$W/gate.out" 2>&1; RC=$?
chk "run-gate (no source) rc=0" "0" "$RC"
grep -q "RUN_GATE_OK" "$W/gate.out" && note "PASS: RUN_GATE_OK with zero fetch sources" \
  || { note "FAIL: gate ok"; cat "$W/gate.out"; fail=1; }
grep -q "adopted=1" "$W/gate.out" && note "PASS: gate adopted=1 (reused admitted object)" \
  || { note "FAIL: gate adopted"; grep gate: "$W/gate.out"; fail=1; }
grep -q "fetched=0" "$W/gate.out" && note "PASS: gate fetched=0 (ZERO REDOWNLOAD)" \
  || { note "FAIL: gate fetched"; grep gate: "$W/gate.out"; fail=1; }

# ---------- 8. negative: corrupt cache bytes ---------------------------------
rm -rf "$W/cache2" "$W/store2"
cp -r "$W/cache" "$W/cache2"
SNAP2="$W/cache2/models--${REPO//\//--}/snapshots/$REV"
python3 - "$SNAP2/fixture.txt" <<'EOF'
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
b[500] ^= 0xFF  # same length, wrong bytes -> sha mismatch vs manifest
open(p, 'wb').write(bytes(b))
EOF
"$CARL" hf-adopt --manifest "$ENV" --cache "$W/cache2" --store "$W/store2" \
  --trust-record "$W/gate-trust.btr" > "$W/adopt-bad.out" 2>&1; RC=$?
chk "corrupt cache rc=1" "1" "$RC"
grep -q "corrupt=1" "$W/adopt-bad.out" && note "PASS: corrupt=1 reported" \
  || { note "FAIL: corrupt counts"; grep gate: "$W/adopt-bad.out"; fail=1; }
grep -q "adopted=0" "$W/adopt-bad.out" && note "PASS: corrupt bytes never adopted" || { note "FAIL: adopted despite corrupt"; fail=1; }
[ ! -f "$W/store2/objects/$FSHA" ] && note "PASS: no object admitted for corrupt bytes" \
  || { note "FAIL: object admitted from corrupt bytes"; fail=1; }
grep -q "hf-adopt: FAIL" "$W/adopt-bad.out" && note "PASS: explicit FAIL state" || { note "FAIL: no FAIL state"; fail=1; }

# ---------- 9. negative: missing cache file (fetch-later, not fatal) --------
mkdir -p "$W/cache3"
"$CARL" hf-adopt --manifest "$ENV" --cache "$W/cache3" --store "$W/store3" \
  --trust-record "$W/gate-trust.btr" > "$W/adopt-miss.out" 2>&1; RC=$?
chk "missing cache rc=0" "0" "$RC"
grep -q "missing=1" "$W/adopt-miss.out" && note "PASS: missing=1 reported (run-gate fetches later)" \
  || { note "FAIL: missing counts"; grep gate: "$W/adopt-miss.out"; fail=1; }
grep -q "adopted=0" "$W/adopt-miss.out" && note "PASS: nothing adopted without cache bytes" || { note "FAIL: adopted w/o bytes"; fail=1; }

# ---------- 10. negative: trust record that does not pin the signer ---------
"$CARL" hf-adopt --manifest "$ENV" --cache "$W/cache" --store "$W/store4" \
  --trust-record "$W/neg-trust.btr" > "$W/adopt-untrusted.out" 2>&1; RC=$?
chk "unpinned signer rc=1" "1" "$RC"
grep -qi "UntrustedSigner" "$W/adopt-untrusted.out" && note "PASS: UntrustedSigner reported" \
  || { note "FAIL: untrusted output"; cat "$W/adopt-untrusted.out"; fail=1; }

# ---------- 11. negative: tampered envelope ----------------------------------
python3 - "$ENV" "$W/tampered.btr" <<'EOF'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
b[20] ^= 0xFF  # corrupt domain tag/manifest bytes -> envelope must fail closed
open(sys.argv[2], 'wb').write(bytes(b))
EOF
"$CARL" hf-adopt --manifest "$W/tampered.btr" --cache "$W/cache" --store "$W/store5" \
  --trust-record "$W/gate-trust.btr" > "$W/adopt-tamper.out" 2>&1; RC=$?
chk "tampered envelope rc=1" "1" "$RC"
grep -q "hf-adopt: FAIL" "$W/adopt-tamper.out" && note "PASS: tamper reports FAIL explicitly" \
  || { note "FAIL: tamper output"; cat "$W/adopt-tamper.out"; fail=1; }

note "----------------------------------------"
[ $fail -eq 0 ] && note "HF_ADOPT_E2E_PASS" || note "HF_ADOPT_E2E_FAIL"
exit $fail