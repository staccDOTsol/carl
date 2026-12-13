#!/bin/bash
# carl two-independent-seeds E2E (spec §3 / Stage 2 lines 37-39):
#  - two INDEPENDENT mirror stores serve the SAME signed manifest + bytes
#  - byte-match across both seeds (and vs the manifest sha256)
#  - corrupt seed-A bytes -> gate retries the OTHER seed, never bypasses
#  - corrupt-ONLY source -> NoCompleteSource (refusal, no bypass button)
#  - failure states: InsufficientDisk rc1, MissingRuntime rc1,
#    UntrustedSigner rc1, tampered envelope rc1
#  - stale manifest anchor -> rc3 NotAdmissible (line 39)
#  - reorged anchor        -> rc3 NotAdmissible (line 39)
#
# Fixtures reused from the mirror/anchor E2E world:
#   /root/mirror-e2e/{manifest.btr,fixture.txt,mirror-sk.hex,store/}
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
M=/root/mirror-e2e
W=/root/twoseed-e2e
BSK=/root/carl-fleet/.operator-keys/bootstrap-signer.hex
PORT_A=8411
PORT_B=8412
H=2000          # anchor record height
HEAD=$((H+10))  # gate head height (>= block_ref + required_depth 6)

for f in "$M/manifest.btr" "$M/fixture.txt" "$M/mirror-sk.hex"; do
  [ -f "$f" ] || { echo "FAIL: mirror-e2e world missing: $f"; exit 1; }
done

rm -rf "$W" && mkdir -p "$W"
fail=0
note() { printf '%s\n' "$*"; }
chk() { # chk <desc> <expected> <actual>
  if [ "$2" = "$3" ]; then note "PASS: $1"; else note "FAIL: $1 (expected $2 got $3)"; fail=1; fi
}

FSHA=$(sha256sum "$M/fixture.txt" | cut -d' ' -f1)
note "fixture sha256: $FSHA"

# ---------- 1. trust records --------------------------------------------------
MIRROR_PK=$("$CARL" trust-gen --sk "$M/mirror-sk.hex" --out "$W/probe.btr" 2>/dev/null \
  | awk '/^signer:/ {print $2}')
chk "mirror pk derived (b3cd6980...)" "b3cd6980" "${MIRROR_PK:0:8}"
"$CARL" trust-gen --sk "$BSK" --add-key "$MIRROR_PK" --out "$W/gate-trust.btr" > "$W/trust.out" 2>&1
chk "gate trust record minted" "0" "$?"
"$CARL" trust-gen --sk-out "$W/rand-sk.hex" --out "$W/neg-trust.btr" > "$W/negtrust.out" 2>&1
chk "neg trust record minted" "0" "$?"

# ---------- 2. anchor root / records / proof ----------------------------------
ROOT_HEX=$("$CARL" anchor-root "$M/manifest.btr" --out "$W/root.btr" 2>/dev/null \
  | awk '/^root:/ {print $2}')
chk "anchor root built (root hex parsed)" "64" "${#ROOT_HEX}"
"$CARL" anchor-record --root "$ROOT_HEX" --leaves 1 --network testnet3 \
  --block-ref "$H" --block-id "$ROOT_HEX" --anchored-at 1797073900 \
  --required-depth 6 --sk "$M/mirror-sk.hex" --out "$W/rec.btr" > "$W/rec.out" 2>&1
chk "anchor record minted" "0" "$?"
# Stale anchor record: anchored BEFORE the manifest was published (line 39).
"$CARL" anchor-record --root "$ROOT_HEX" --leaves 1 --network testnet3 \
  --block-ref "$H" --block-id "$ROOT_HEX" --anchored-at 1 \
  --required-depth 6 --sk "$M/mirror-sk.hex" --out "$W/rec-stale.btr" > "$W/recstale.out" 2>&1
chk "stale anchor record minted" "0" "$?"
"$CARL" anchor-proof "$M/manifest.btr" --index 0 --out "$W/proof0.btr" > "$W/proof.out" 2>&1
chk "anchor proof extracted" "0" "$?"

# ---------- 3. two independent seed stores + servers ---------------------------
mkdir -p "$W/seedA/files" "$W/seedB/files"
cp -r "$M/store/." "$W/seedA/"
cp -r "$M/store/." "$W/seedB/"
cp "$M/fixture.txt" "$W/seedA/files/fixture.txt"
cp "$M/fixture.txt" "$W/seedB/files/fixture.txt"
nohup "$CARL" mirror serve --store "$W/seedA" --port "$PORT_A" > "$W/serveA.log" 2>&1 &
SRVA=$!
nohup "$CARL" mirror serve --store "$W/seedB" --port "$PORT_B" > "$W/serveB.log" 2>&1 &
SRVB=$!
trap 'kill $SRVA $SRVB 2>/dev/null' EXIT
for i in $(seq 1 50); do
  curl -sf "http://127.0.0.1:$PORT_A/health" > /dev/null 2>&1 && break
  sleep 0.2
done
for i in $(seq 1 50); do
  curl -sf "http://127.0.0.1:$PORT_B/health" > /dev/null 2>&1 && break
  sleep 0.2
done
curl -sf "http://127.0.0.1:$PORT_A/health" > /dev/null || { note "FAIL: seed A server down"; cat "$W/serveA.log"; exit 1; }
curl -sf "http://127.0.0.1:$PORT_B/health" > /dev/null || { note "FAIL: seed B server down"; cat "$W/serveB.log"; exit 1; }
note "PASS: both seed servers up (: $PORT_A, : $PORT_B)"

# ---------- 4. identical signed metadata + byte-match across BOTH seeds --------
curl -sf "http://127.0.0.1:$PORT_A/manifest.btr" -o "$W/envA.btr" || { note "FAIL: envelope A"; exit 1; }
curl -sf "http://127.0.0.1:$PORT_B/manifest.btr" -o "$W/envB.btr" || { note "FAIL: envelope B"; exit 1; }
cmp -s "$W/envA.btr" "$W/envB.btr"; chk "both seeds serve IDENTICAL signed envelope" "0" "$?"
curl -sf "http://127.0.0.1:$PORT_A/files/fixture.txt" -o "$W/a.bin" || { note "FAIL: file A"; exit 1; }
curl -sf "http://127.0.0.1:$PORT_B/files/fixture.txt" -o "$W/b.bin" || { note "FAIL: file B"; exit 1; }
chk "seed A bytes == manifest sha256" "$FSHA" "$(sha256sum "$W/a.bin" | cut -d' ' -f1)"
chk "seed B bytes == manifest sha256" "$FSHA" "$(sha256sum "$W/b.bin" | cut -d' ' -f1)"
cmp -s "$W/a.bin" "$W/b.bin"; chk "seed A bytes == seed B bytes (byte-match across seeds)" "0" "$?"

# ---------- 5. positive: fetch via two sources, admit ---------------------------
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --source "http://127.0.0.1:$PORT_B" \
  --store "$W/store1" > "$W/gate1.out" 2>&1; RC=$?
chk "gate rc=0 (two sources offered)" "0" "$RC"
grep -q "RUN_GATE_OK" "$W/gate1.out" && note "PASS: RUN_GATE_OK" || { note "FAIL: gate1"; cat "$W/gate1.out"; fail=1; }
grep -q "fetched=1" "$W/gate1.out" && note "PASS: fetched=1" || { note "FAIL: fetched count"; grep gate: "$W/gate1.out"; fail=1; }
if [ -f "$W/store1/objects/$FSHA" ]; then
  chk "admitted object bytes == fixture" "$FSHA" "$(sha256sum "$W/store1/objects/$FSHA" | cut -d' ' -f1)"
else
  note "FAIL: object missing"; ls -R "$W/store1" 2>/dev/null; fail=1
fi

# ---------- 6. retry other seed: corrupt seed A bytes ---------------------------
printf 'CORRUPT-BYTES-FROM-SEED-A-not-the-manifest-payload-at-all\n' > "$W/seedA/files/fixture.txt"
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --source "http://127.0.0.1:$PORT_B" \
  --store "$W/store2" > "$W/gate2.out" 2>&1; RC=$?
chk "corrupt-first-source rc=0 (retried seed B)" "0" "$RC"
grep -q "RUN_GATE_OK" "$W/gate2.out" && note "PASS: retry-other-seed RUN_GATE_OK" || { note "FAIL: gate2"; cat "$W/gate2.out"; fail=1; }
grep -qi "unverified" "$W/gate2.out" && note "PASS: corrupt source bytes reported unverified (discarded, not bypassed)" \
  || note "  (warn line not captured; retry still proven by rc=0 + correct object)"
if [ -f "$W/store2/objects/$FSHA" ]; then
  chk "retry admitted object bytes == fixture" "$FSHA" "$(sha256sum "$W/store2/objects/$FSHA" | cut -d' ' -f1)"
else
  note "FAIL: retry object missing"; fail=1
fi

# ---------- 7. corrupt ONLY source -> refuse, no bypass --------------------------
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" \
  --store "$W/store3" > "$W/gate3.out" 2>&1; RC=$?
chk "corrupt-only source rc=1 (NoCompleteSource, no bypass)" "1" "$RC"
grep -q "NoCompleteSource" "$W/gate3.out" && note "PASS: NoCompleteSource reported" || { note "FAIL: gate3 output"; cat "$W/gate3.out"; fail=1; }
cp "$M/fixture.txt" "$W/seedA/files/fixture.txt"   # restore seed A

# ---------- 8. failure state: insufficient disk ----------------------------------
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --store "$W/store4" --free-bytes 10 \
  > "$W/gate4.out" 2>&1; RC=$?
chk "insufficient disk rc=1" "1" "$RC"
grep -q "InsufficientDisk" "$W/gate4.out" && note "PASS: InsufficientDisk reported" || { note "FAIL: gate4"; cat "$W/gate4.out"; fail=1; }

# ---------- 9. failure state: missing runtime ------------------------------------
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --store "$W/store5" --runner "$W/no-such-runner" \
  > "$W/gate5.out" 2>&1; RC=$?
chk "missing runtime rc=1" "1" "$RC"
grep -q "MissingRuntime" "$W/gate5.out" && note "PASS: MissingRuntime reported" || { note "FAIL: gate5"; cat "$W/gate5.out"; fail=1; }
# positive: a runtime that EXISTS passes the gate (adopt path; store1 already admitted)
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --store "$W/store1" --runner /bin/sh \
  > "$W/gate6.out" 2>&1; RC=$?
chk "present runtime rc=0" "0" "$RC"
grep -q "RUN_GATE_OK" "$W/gate6.out" && note "PASS: present-runtime RUN_GATE_OK" || { note "FAIL: gate6"; cat "$W/gate6.out"; fail=1; }

# ---------- 10. refuse untrusted + tampered artifacts -----------------------------
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/neg-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --store "$W/store7" \
  > "$W/gate7.out" 2>&1; RC=$?
chk "unpinned signer rc=1" "1" "$RC"
grep -qi "UntrustedSigner" "$W/gate7.out" && note "PASS: UntrustedSigner reported" || { note "FAIL: gate7"; cat "$W/gate7.out"; fail=1; }
python3 - "$W/envA.btr" "$W/tampered.btr" <<'EOF'
import sys
b = bytearray(open(sys.argv[1],'rb').read())
b[20] ^= 0xFF  # inside the manifest bytes -> signature must fail
open(sys.argv[2],'wb').write(bytes(b))
EOF
"$CARL" run-gate --manifest "$W/tampered.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --store "$W/store8" \
  > "$W/gate9.out" 2>&1; RC=$?
chk "tampered envelope rc=1" "1" "$RC"
grep -q "run-gate: FAIL" "$W/gate9.out" && note "PASS: tamper reports FAIL explicitly" || { note "FAIL: tamper output"; cat "$W/gate9.out"; fail=1; }

# ---------- 11. stale manifest anchor (line 39) ------------------------------------
"$CARL" anchor-check "$W/rec-stale.btr" "$W/proof0.btr" --head-height "$HEAD" --manifest "$M/manifest.btr" > "$W/stale-check.out" 2>&1
grep -qi "stale" "$W/stale-check.out" && note "PASS: anchor-check reports stale for a pre-publication anchor" \
  || { note "FAIL: stale-check"; cat "$W/stale-check.out"; fail=1; }
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec-stale.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --store "$W/store9" \
  > "$W/gate8.out" 2>&1; RC=$?
chk "stale manifest anchor rc=3" "3" "$RC"
grep -q "NotAdmissible" "$W/gate8.out" && note "PASS: NotAdmissible reported for stale anchor" || { note "FAIL: gate8"; cat "$W/gate8.out"; fail=1; }

# ---------- 12. reorged anchor (line 39) -------------------------------------------
BLOCKALT=$(printf 'a%.0s' $(seq 1 64))   # 64 lowercase hex chars != rec.block_id
"$CARL" run-gate --manifest "$W/envA.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --trust-record "$W/gate-trust.btr" \
  --source "http://127.0.0.1:$PORT_A" --store "$W/store10" --block-at-record "$BLOCKALT" \
  > "$W/gate10.out" 2>&1; RC=$?
chk "reorged anchor rc=3" "3" "$RC"
grep -q "NotAdmissible" "$W/gate10.out" && note "PASS: NotAdmissible reported for reorged anchor" || { note "FAIL: gate10"; cat "$W/gate10.out"; fail=1; }

note "----------------------------------------"
if [ "$fail" -eq 0 ]; then note "TWOSEED_E2E_PASS"; else note "TWOSEED_E2E_FAIL"; fi
exit "$fail"