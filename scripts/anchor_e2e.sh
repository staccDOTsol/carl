#!/bin/bash
# Qwencoin anchor E2E (BUILDLOG Stage 2 line 32): batch Merkle root over
# canonical manifests, leaf->anchor proof, signed anchor record, and
# separately validated inclusion + state classification (pending/confirmed/
# stale/reorged + bad anchor/bad proof). Fail-closed everywhere.
set -u
C=/root/carl-fleet/zig-out/bin/carl
M1=/root/mirror-e2e/manifest.btr
M2=/root/mirror-e2e/manifest-v2.btr
SK=/root/mirror-e2e/mirror-sk.hex
D=/root/anchor-e2e
rm -rf "$D"; mkdir -p "$D"; cd "$D" || exit 1
GOODC=0 NFAIL=0
chk() {
  if [ "$2" = "$3" ]; then GOODC=$((GOODC+1)); echo "PASS $1 (rc=$3)"; else NFAIL=$((NFAIL+1)); echo "FAIL $1 (want rc=$2 got rc=$3)"; fi
}
ok()  { GOODC=$((GOODC+1)); }
bad() { NFAIL=$((NFAIL+1)); }

echo "== 1. batch root over 2 canonical manifests"
$C anchor-root "$M1" "$M2" --network regtest > root.out 2>&1 || { cat root.out; exit 1; }
ROOT=$(sed -n "s|^root: ||p" root.out)
LC=$(sed -n "s|^leaf_count: ||p" root.out)
echo "root=$ROOT leaf_count=$LC"
if [ "$LC" = "2" ]; then ok; echo "PASS leaf_count=2"; else bad; echo "FAIL leaf_count=$LC"; fi

echo "== 2. leaf->anchor inclusion proofs for both leaves"
$C anchor-proof "$M1" "$M2" --index 0 --out proof0.btr > p0.out 2>&1 || { cat p0.out; exit 1; }
$C anchor-proof "$M1" "$M2" --index 1 --out proof1.btr > p1.out 2>&1 || { cat p1.out; exit 1; }
if grep -q "^root: $ROOT" p0.out && grep -q "^root: $ROOT" p1.out; then ok; echo "PASS proofs bind to batch root"; else bad; echo "FAIL proof/root mismatch"; fi

BLOCKID=$(python3 -c 'import secrets;print(secrets.token_hex(32))')
OTHERID=$(python3 -c 'import secrets;print(secrets.token_hex(32))')
OTHERROOT=$(python3 -c 'import secrets;print(secrets.token_hex(32))')

echo "== 3. signed anchor record (confirmed geometry: block_ref=100 depth=6)"
$C anchor-record --root "$ROOT" --leaves 2 --network regtest --block-ref 100 \
  --block-id "$BLOCKID" --anchored-at 1797073900 --required-depth 6 \
  --sk "$SK" --out record.btr > rec.out 2>&1 || { cat rec.out; exit 1; }
if grep -q '^signature:' rec.out; then ok; echo "PASS record signed"; else bad; echo "FAIL record unsigned"; fi

echo "== 4. POSITIVE: confirmed + admissible (rc=0), both leaves"
$C anchor-check record.btr proof0.btr --head-height 106 --manifest "$M1" > c0.out 2>&1; rc=$?
chk "confirmed leaf0" 0 "$rc"
if grep -q 'state:    confirmed admissible=true' c0.out; then ok; else bad; echo "FAIL state line:"; cat c0.out; fi
$C anchor-check record.btr proof1.btr --head-height 106 --manifest "$M2" > c1.out 2>&1; rc=$?
chk "confirmed leaf1" 0 "$rc"

echo "== 5. NEGATIVE: pending (head 105 => depth 5 < required 6)"
$C anchor-check record.btr proof0.btr --head-height 105 > pend.out 2>&1; rc=$?
chk "pending not admissible" 3 "$rc"
if grep -q 'state:    pending admissible=false' pend.out; then ok; else bad; echo "FAIL state:"; cat pend.out; fi

echo "== 6. NEGATIVE: reorged (block at record height differs)"
$C anchor-check record.btr proof0.btr --head-height 106 --block-at-record "$OTHERID" > reorg.out 2>&1; rc=$?
chk "reorged not admissible" 3 "$rc"
if grep -q 'state:    reorged' reorg.out; then ok; else bad; echo "FAIL state:"; cat reorg.out; fi

echo "== 7. NEGATIVE: stale (record anchored BEFORE manifest published_at)"
$C anchor-record --root "$ROOT" --leaves 2 --network regtest --block-ref 100 \
  --block-id "$BLOCKID" --anchored-at 1797073800 --required-depth 6 \
  --sk "$SK" --out record-stale.btr > recstale.out 2>&1 || { cat recstale.out; exit 1; }
$C anchor-check record-stale.btr proof0.btr --head-height 106 --manifest "$M1" > stale.out 2>&1; rc=$?
chk "stale not admissible" 3 "$rc"
if grep -q 'state:    stale' stale.out; then ok; else bad; echo "FAIL state:"; cat stale.out; fi

echo "== 8. NEGATIVE: bad anchor (record root != batch root)"
$C anchor-record --root "$OTHERROOT" --leaves 2 --network regtest --block-ref 100 \
  --block-id "$BLOCKID" --anchored-at 1797073900 --required-depth 6 \
  --sk "$SK" --out record-badroot.btr > recbad.out 2>&1 || { cat recbad.out; exit 1; }
$C anchor-check record-badroot.btr proof0.btr --head-height 106 --manifest "$M1" > badroot.out 2>&1; rc=$?
chk "bad anchor not admissible" 3 "$rc"
if grep -q 'admissible=false' badroot.out; then ok; else bad; echo "FAIL:"; cat badroot.out; fi

echo "== 9. NEGATIVE: tampered proof (inclusion broken, structure intact)"
python3 - <<'PYEOF'
d = bytearray(open('proof0.btr','rb').read())
assert d[:18] == b'd11:leaf_digest32:', d[:18]
d[20] ^= 0xff
open('proof-bad.btr','wb').write(bytes(d))
PYEOF
$C anchor-check record.btr proof-bad.btr --head-height 106 --manifest "$M1" > badproof.out 2>&1; rc=$?
chk "tampered proof not admissible" 3 "$rc"
if grep -q 'admissible=false' badproof.out; then ok; else bad; echo "FAIL:"; cat badproof.out; fi

echo "== 10. NEGATIVE: tampered record (signature no longer matches)"
python3 - <<'PYEOF'
d = bytearray(open('record.btr','rb').read())
i = d.find(b'9:signature64:')
assert i >= 0
d[i+13+20] ^= 0xff
open('record-tampered.btr','wb').write(bytes(d))
PYEOF
$C anchor-check record-tampered.btr proof0.btr --head-height 106 --manifest "$M1" > badrec.out 2>&1; rc=$?
chk "tampered record not admissible" 3 "$rc"
if grep -q 'admissible=false' badrec.out; then ok; else bad; echo "FAIL:"; cat badrec.out; fi

echo
echo "ANCHOR_E2E: ok=$GOODC fail=$NFAIL"
if [ "$NFAIL" = 0 ]; then echo ANCHOR_E2E_ALL_OK; else echo ANCHOR_E2E_FAIL; exit 1; fi
