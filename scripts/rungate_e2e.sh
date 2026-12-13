#!/bin/bash
# carl run-gate E2E (spec §3): trusted manifest + anchor inclusion ->
# adopt/fetch -> full-file verify -> atomic immutable admission -> exact
# objects for the runner.
#
# Positive: gate admits fixture.txt from a live mirror over --source,
#           objects land in <store>/objects/<sha256>, RUN_GATE_OK; a second
#           run adopts from the store (idempotent).
# Negative: tampered envelope        -> rc 1 (signature/gate failure)
#           trust record not pinning -> rc 1 (UntrustedSigner)
#           head-height too low      -> rc 3 (NotAdmissible)
#
# Fixtures reused from the mirror/anchor E2E worlds:
#   /root/mirror-e2e/manifest.btr  raw manifest (signer b3cd6980...)
#   /root/mirror-e2e/store/        mirror store (envelope + descriptor)
#   /root/mirror-e2e/fixture.txt   payload bytes (110592 B)
#   /root/mirror-e2e/mirror-sk.hex mirror signing key
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
M=/root/mirror-e2e
W=/root/rungate-e2e
BSK=/root/carl-fleet/.operator-keys/bootstrap-signer.hex
PORT=8317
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
# Derive the mirror pk by minting a probe record with the mirror sk (trust-gen
# prints the signer pk; minting does not gate the signer, import would).
MIRROR_PK=$("$CARL" trust-gen --sk "$M/mirror-sk.hex" --out "$W/probe.btr" 2>/dev/null \
  | awk '/^signer:/ {print $2}')
chk "mirror pk derived (b3cd6980...)" "b3cd6980" "${MIRROR_PK:0:8}"
# Rotation signed by the PINNED bootstrap key adds the mirror pk.
"$CARL" trust-gen --sk "$BSK" --add-key "$MIRROR_PK" --out "$W/gate-trust.btr" > "$W/gate-trust.out" 2>&1
chk "gate trust record minted" "0" "$?"
# Negative trust record: random signer, pins nothing new (no mirror pk).
"$CARL" trust-gen --sk-out "$W/rand-sk.hex" --out "$W/neg-trust.btr" > "$W/neg-trust.out" 2>&1
chk "neg trust record minted" "0" "$?"

# ---------- 2. anchor root / record / proof over the fixture manifest -------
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
grep -qi "confirmed" "$W/check.out" && note "  (state confirmed)" \
  || { note "  anchor-check output:"; cat "$W/check.out"; }

# ---------- 3. mirror store payload + server --------------------------------
mkdir -p "$M/store/files"
cp "$M/fixture.txt" "$M/store/files/fixture.txt"
nohup "$CARL" mirror serve --store "$M/store" --port "$PORT" > "$W/serve.log" 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null' EXIT
for i in $(seq 1 50); do
  curl -sf "http://127.0.0.1:$PORT/health" > /dev/null 2>&1 && break
  sleep 0.2
done
curl -sf "http://127.0.0.1:$PORT/health" > /dev/null || { note "FAIL: mirror server did not come up"; cat "$W/serve.log"; exit 1; }
note "PASS: mirror server up on :$PORT"

# envelope as the mirror serves it
curl -sf "http://127.0.0.1:$PORT/manifest.btr" -o "$W/envelope.btr" || { note "FAIL: envelope fetch"; exit 1; }
chk "envelope fetched" "574" "$(stat -c%s "$W/envelope.btr")"

GATE="$CARL run-gate --manifest $W/envelope.btr --record $W/rec.btr --proof $W/proof0.btr --head-height $HEAD --store $W/store --source http://127.0.0.1:$PORT --trust-record $W/gate-trust.btr"

# ---------- 4. positive: fetch + verify + admit ------------------------------
$GATE > "$W/gate.out" 2>&1; RC=$?
chk "gate run rc=0" "0" "$RC"
grep -q "RUN_GATE_OK" "$W/gate.out" && note "PASS: RUN_GATE_OK printed" || { note "FAIL: no RUN_GATE_OK"; cat "$W/gate.out"; fail=1; }
grep -q "state=confirmed" "$W/gate.out" && note "PASS: anchor state=confirmed" || { note "FAIL: anchor state"; fail=1; }
grep -q "availability: not_checked" "$W/gate.out" && note "PASS: availability=not_checked (no catalog snapshot given; catalog path unit-tested)" || { note "FAIL: availability"; fail=1; }
OBJ="$W/store/objects/$FSHA"
[ -f "$OBJ" ] && note "PASS: object admitted at objects/$FSHA" || { note "FAIL: object missing"; ls -R "$W/store" 2>/dev/null; fail=1; }
[ -f "$OBJ" ] && chk "object bytes == fixture" "$FSHA" "$(sha256sum "$OBJ" | cut -d' ' -f1)"
grep -q "fetched=1" "$W/gate.out" && note "PASS: fetched=1 (HTTP fetch path)" || { note "FAIL: fetch count"; grep gate: "$W/gate.out"; fail=1; }

# ---------- 5. idempotence: second run adopts from the store ----------------
$GATE > "$W/gate2.out" 2>&1; RC=$?
chk "gate rerun rc=0" "0" "$RC"
grep -q "RUN_GATE_OK" "$W/gate2.out" && note "PASS: rerun RUN_GATE_OK (adopt path)" || { note "FAIL: rerun"; cat "$W/gate2.out"; fail=1; }
grep -q "fetched=0" "$W/gate2.out" && note "PASS: rerun fetched=0 (no re-download)" || { note "FAIL: rerun fetched"; fail=1; }

# ---------- 5b. fast-adopt: unchanged immutable object is NOT re-hashed -------
# Spec line 36: "no rehash of unchanged immutable objects for UI" — the gate
# trusts the admission record + content-addressed name and reports the skip.
$GATE --fast-adopt > "$W/gate-fast.out" 2>&1; RC=$?
chk "fast-adopt rc=0" "0" "$RC"
grep -q "RUN_GATE_OK" "$W/gate-fast.out" && note "PASS: fast-adopt RUN_GATE_OK" || { note "FAIL: fast-adopt"; cat "$W/gate-fast.out"; fail=1; }
grep -q "rehash skipped: fast-adopt" "$W/gate-fast.out" && note "PASS: fast-adopt skipped rehash of the admitted object" || { note "FAIL: no rehash-skip marker"; cat "$W/gate-fast.out"; fail=1; }
grep -q "fetched=0" "$W/gate-fast.out" && note "PASS: fast-adopt fetched=0" || { note "FAIL: fast-adopt fetched"; fail=1; }

# ---------- 6. negative: tampered envelope -----------------------------------
python3 - "$W/envelope.btr" "$W/tampered.btr" <<'EOF'
import sys
b = bytearray(open(sys.argv[1],'rb').read())
b[20] ^= 0xFF  # corrupt manifest bytes -> signature must fail
open(sys.argv[2],'wb').write(bytes(b))
EOF
$CARL run-gate --manifest "$W/tampered.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --store "$W/store2" --source "http://127.0.0.1:$PORT" \
  --trust-record "$W/gate-trust.btr" > "$W/gate-tamper.out" 2>&1; RC=$?
chk "tampered envelope rc=1" "1" "$RC"
grep -q "run-gate: FAIL" "$W/gate-tamper.out" && note "PASS: tamper reports FAIL explicitly" || { note "FAIL: tamper output"; cat "$W/gate-tamper.out"; fail=1; }

# ---------- 7. negative: trust record that does not pin the signer ----------
$CARL run-gate --manifest "$W/envelope.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$HEAD" --store "$W/store3" --source "http://127.0.0.1:$PORT" \
  --trust-record "$W/neg-trust.btr" > "$W/gate-untrusted.out" 2>&1; RC=$?
chk "unpinned signer rc=1" "1" "$RC"
grep -qi "UntrustedSigner" "$W/gate-untrusted.out" && note "PASS: UntrustedSigner reported" || { note "FAIL: untrusted output"; cat "$W/gate-untrusted.out"; fail=1; }

# ---------- 8. negative: head-height below required depth --------------------
$CARL run-gate --manifest "$W/envelope.btr" --record "$W/rec.btr" --proof "$W/proof0.btr" \
  --head-height "$H" --store "$W/store4" --source "http://127.0.0.1:$PORT" \
  --trust-record "$W/gate-trust.btr" > "$W/gate-head.out" 2>&1; RC=$?
chk "low head-height rc=3" "3" "$RC"
grep -q "NotAdmissible" "$W/gate-head.out" && note "PASS: NotAdmissible reported" || { note "FAIL: head output"; cat "$W/gate-head.out"; fail=1; }

note "----------------------------------------"
[ $fail -eq 0 ] && note "RUNGATE_E2E_PASS" || note "RUNGATE_E2E_FAIL"
exit $fail