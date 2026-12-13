#!/bin/bash
# Trust-keys CLI E2E: pinned operator keys, signed rotation, rollback
# protection, revocation — all against a LIVE carl binary + isolated config.
#
# Run inside WSL (mirrored networking):
#   bash /root/carl-fleet/scripts/trust_e2e.sh
#
# Expects:
#   - built binary at /root/carl-fleet/zig-out/bin/carl (ReleaseSafe)
#   - bootstrap signer secret at /mnt/c/Users/User/carl-fleet/.operator-keys/bootstrap-signer.hex
#   - bundled root src/trust_default.btr minted with the kept secrets
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
WORK=/root/trust-e2e
BSK_FILE=/mnt/c/Users/User/carl-fleet/.operator-keys/bootstrap-signer.hex
BOOTSTRAP_TRUST_PK=4b5f41229dc3426acd4a7307705cede2dd3780184cf4dc1c70cb0814137b1602
BSK=$(cat "$BSK_FILE")

rm -rf "$WORK"; mkdir -p "$WORK"
export XDG_CONFIG_HOME="$WORK/cfg"
cd "$WORK"

pass=*** fail=0
chk() { # chk <name> <expected_rc> <cmd...>
  local name="$1" want="$2"; shift 2
  "$@" >"$name.out" 2>&1; local rc=$?
  if [ "$rc" = "$want" ]; then
    pass=*** echo "OK   $name (rc=$rc)"
  else
    fail=$((fail+1)); echo "FAIL $name (rc=$rc want=$want)"; cat "$name.out"
  fi
}
grepq() { # grepq <file> <pattern> <name>
  if grep -q "$2" "$1"; then pass=*** echo "OK   $3"
  else fail=$((fail+1)); echo "FAIL $3 (pattern '$2' missing from $1)"; fi
}

signer_of() { grep -m1 '^signer:' "$1" | awk '{print $2}'; }

echo "== 1. fresh install shows bundled pinned root =="
chk t1_show 0 "$CARL" trust-show
grepq t1_show.out "^source:       bundled$" "t1 source=bundled"
grepq t1_show.out "^key_epoch:    1$" "t1 epoch=1"
grepq t1_show.out "signature:    valid$" "t1 signature valid"
grepq t1_show.out "$BOOTSTRAP_TRUST_PK" "t1 bootstrap trust key pinned"

echo "== 2. mint operator keys (probe records; signer pk harvested from stdout) =="
chk t2_op1 0 "$CARL" trust-gen --sk-out "$WORK/op1-sk.hex" --add-key "$BOOTSTRAP_TRUST_PK" --out "$WORK/probe1.btr"
chk t2_op2 0 "$CARL" trust-gen --sk-out "$WORK/op2-sk.hex" --add-key "$BOOTSTRAP_TRUST_PK" --out "$WORK/probe2.btr"
chk t2_stranger 0 "$CARL" trust-gen --sk-out "$WORK/stranger-sk.hex" --add-key "$BOOTSTRAP_TRUST_PK" --out "$WORK/probe-stranger.btr"
OP1=$(signer_of t2_op1.out); OP2=$(signer_of t2_op2.out); STR=$(signer_of t2_stranger.out)
[ -n "$OP1" ] && [ -n "$OP2" ] && [ -n "$STR" ] && { pass=*** echo "OK   t2 keys harvested (op1=${OP1:0:8}… op2=${OP2:0:8}… stranger=${STR:0:8}…)"; } || { fail=$((fail+1)); echo "FAIL t2 key harvest"; }
[ "$OP1" != "$OP2" ] && [ "$OP1" != "$STR" ] && [ "$OP2" != "$STR" ] && { pass=*** echo "OK   t2 keys distinct"; } || { fail=$((fail+1)); echo "FAIL t2 keys distinct"; }

echo "== 3. signed rotation by the pinned bootstrap signer: accept =="
sleep 1
chk t3_rot2_gen 0 "$CARL" trust-gen --sk "$BSK" --add-key "$OP1" --out "$WORK/rot2.btr"
grepq t3_rot2_gen.out "^signer:       7b3d9ff5" "t3 rot2 signed by bootstrap signer"
chk t3_rot2_import 0 "$CARL" trust-import "$WORK/rot2.btr"
chk t3_show 0 "$CARL" trust-show
grepq t3_show.out "^source:       imported$" "t3 source=imported"
grepq t3_show.out "^key_epoch:    2$" "t3 epoch=2"
grepq t3_show.out "$OP1" "t3 operator key pinned"
grepq t3_show.out "signature:    valid$" "t3 signature valid"

echo "== 4. rollback protection: re-import same record rejected =="
chk t4_rollback 1 "$CARL" trust-import "$WORK/rot2.btr"
grepq t4_rollback.out "Regression\|rollback" "t4 structured rollback message"

echo "== 5. revocation: revoke OP1 + add OP2, then rejected re-pin of OP1 =="
sleep 1
# Mint the revival record NOW (while OP1 is not yet revoked in the active
# record) with a high epoch, so the record is self-consistent and its only
# problem at import time is re-pinning a key the ACTIVE record revoked.
chk t5_rev_gen 0 "$CARL" trust-gen --sk "$BSK" --add-key "$OP1" --epoch 9 --out "$WORK/revive.btr"
chk t5_rot3_gen 0 "$CARL" trust-gen --sk "$BSK" --add-key "$OP2" --revoke-key "$OP1" --out "$WORK/rot3.btr"
chk t5_rot3_import 0 "$CARL" trust-import "$WORK/rot3.btr"
chk t5_show 0 "$CARL" trust-show
grepq t5_show.out "^key_epoch:    3$" "t5 epoch=3"
grepq t5_show.out "^revoked:      $OP1" "t5 OP1 revoked"
grepq t5_show.out "$OP2" "t5 OP2 pinned"
sleep 1
chk t5_revg_import 1 "$CARL" trust-import "$WORK/revive.btr"
grepq t5_revg_import.out "RevokedKey\|revoked" "t5 structured revocation message"

echo "== 6. unknown signer rejected =="
# Re-mint the stranger record NOW (fresh epoch) so the ONLY gate it can trip
# is the signer trust-gate, not a regression check against the newer active.
sleep 1
chk t6_gen 0 "$CARL" trust-gen --sk "$(cat "$WORK/stranger-sk.hex")" --add-key "$OP2" --out "$WORK/probe-stranger2.btr"
chk t6_import 1 "$CARL" trust-import "$WORK/probe-stranger2.btr"
grepq t6_import.out "UnknownSigner\|not pinned" "t6 structured unknown-signer message"

echo "== 7. tampered record rejected =="
python3 - "$WORK/rot3.btr" <<'PYEOF'
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
# flip a byte inside the signature blob (after '9:signature64:')
i = b.find(b'9:signature64:')
assert i >= 0, 'signature marker missing'
b[i + 13 + 7] ^= 0x01
open(p, 'wb').write(bytes(b))
PYEOF
chk t7_tamper 1 "$CARL" trust-import "$WORK/rot3.btr"
grepq t7_tamper.out "BadSignature\|signature does not verify" "t7 structured signature message"

echo
echo "pass=$pass fail=$fail"
if [ "$fail" = 0 ]; then echo TRUST_E2E_ALL_OK; else echo TRUST_E2E_FAIL; exit 1; fi
