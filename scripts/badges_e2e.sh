#!/usr/bin/env bash
# badges_e2e.sh — Stage 2 line 46 (four badges) replay-record CLI E2E.
set -u
BIN="${BIN:-/root/carl-fleet/zig-out/bin/carl}"
WORK="${WORK:-/root/badges-e2e}"
rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK"
ok_ct=0
bad_ct=0
ok() { ok_ct=$((ok_ct+1)); echo "  ok: $1"; }
bad() { bad_ct=$((bad_ct+1)); echo "  FAIL: $1"; }

VSK_HEX=$(python3 -c "print('7'*64)")
JOB=$(python3 -c "print('1'*64)")
PROF=$(python3 -c "print('2'*64)")
MODEL=$(python3 -c "print('3'*64)")
ODIG=$(python3 -c "print('4'*64)")

echo "T1: replay-sign mints a signed record"
if "$BIN" replay-sign --job-id "$JOB" --profile-digest "$PROF" --model-digest "$MODEL" \
    --output-digest "$ODIG" --output-length 1234 --backend tfq-gfx1151 \
    --sk "$VSK_HEX" --at 1800000000 --out replay.btr >t1.out 2>t1.err; then
  [ -s replay.btr ] && ok "T1 record written ($(stat -c%s replay.btr) bytes)" || bad "T1 empty record"
  grep -q "wrote replay record" t1.out && ok "T1 stdout confirms" || bad "T1 stdout"
else
  bad "T1 rc=$?"; cat t1.err
fi

echo "T2: replay-show decodes + verifies"
if "$BIN" replay-show replay.btr >t2.out 2>t2.err; then
  grep -q "sig valid" t2.out && ok "T2 sig valid" || bad "T2 sig"
  grep -q "status:    ok" t2.out && ok "T2 status ok" || bad "T2 status"
  grep -q "job_id:    $JOB" t2.out && ok "T2 job binding" || bad "T2 job"
  grep -q "contract:  deterministic-v1" t2.out && ok "T2 contract" || bad "T2 contract"
else
  bad "T2 rc=$?"; cat t2.err
fi

echo "T3: tampered record fails closed"
cp replay.btr tampered.btr
SZ=$(stat -c%s tampered.btr)
python3 - "$SZ" <<'EOF'
import sys
p="tampered.btr"; n=int(sys.argv[1])
b=bytearray(open(p,"rb").read())
b[n//2] ^= 0xFF
open(p,"wb").write(bytes(b))
EOF
if "$BIN" replay-show tampered.btr >t3.out 2>t3.err; then
  bad "T3 tampered record accepted (rc0)"
else
  ok "T3 tampered rejected rc=$?"
fi

echo "T4: bad status token rejected at mint"
if "$BIN" replay-sign --job-id "$JOB" --profile-digest "$PROF" --model-digest "$MODEL" \
    --output-digest "$ODIG" --output-length 1 --status maybe --sk "$VSK_HEX" --out bad.btr >t4.out 2>t4.err; then
  bad "T4 bad status accepted"
else
  grep -q -- "--status" t4.err && ok "T4 rejected with --status message" || bad "T4 message"
fi

echo "T5: missing --output-length is a usage error"
if "$BIN" replay-sign --job-id "$JOB" --profile-digest "$PROF" --model-digest "$MODEL" \
    --output-digest "$ODIG" --sk "$VSK_HEX" --out bad.btr >t5.out 2>t5.err; then
  bad "T5 missing flag accepted"
else
  grep -q -- "--output-length" t5.err && ok "T5 usage error" || bad "T5 message"
fi

echo "T6: disputed replay record round-trips with its own status"
if "$BIN" replay-sign --job-id "$JOB" --profile-digest "$PROF" --model-digest "$MODEL" \
    --output-digest "$ODIG" --output-length 9 --status disputed --sk "$VSK_HEX" --out disp.btr >t6.out 2>t6.err \
  && "$BIN" replay-show disp.btr >t6.show 2>&1; then
  grep -q "status:    disputed" t6.show && ok "T6 disputed distinct status" || bad "T6 status"
else
  bad "T6 rc=$?"
fi

echo
echo "ok=$ok_ct fail=$bad_ct"
[ "$bad_ct" -eq 0 ] && echo BADGES_E2E_PASS || echo BADGES_E2E_FAIL
exit "$bad_ct"
