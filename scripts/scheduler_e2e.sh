#!/usr/bin/env bash
#
# E2E for the Stage 3 scheduler (spec §5 "Schedule"): `carl schedule`.
#
# Fully hermetic (no Tor, no network): builds a pool of signed offers with
# `carl offer-sign`, then exercises the scheduler CLI over it:
#   - happy path: exact model match, headroom math, field echo
#   - warm preference (beats pool order), sticky multi-turn across CLI
#     invocations (session->worker binding persisted atomically; sticky beats
#     warm; full sticky worker re-selects; corrupt sticky map fails closed)
#   - capacity: full -> no_capacity + all_capacity_only; unknown -> excluded
#   - structured capacity errors: per-reason breakdown, retry_after_epoch,
#     never a "scheduled:" line (no silent reroute / model switch)
#   - model/run-profile/verification/tool exactness, billing + price ceiling
#     + currency, context too small, tampered signature, bad args
#
# Run inside WSL or git-bash. Env overrides: CARL.
set -uo pipefail

CARL=${CARL:-./zig-out/bin/carl}
HERE=$(cd "$(dirname "$0")" && pwd)
# Resolve CARL before any cd (the script works inside a temp dir).
case "$CARL" in /*) ;; *) CARL="$HERE/../$CARL" ;; esac
CARL=$(cd "$(dirname "$CARL")" && pwd)/$(basename "$CARL")
WORK=$(mktemp -d /tmp/sched_e2e.XXXXXX)
PASS=*** FAIL=0

ok()   { PASS=*** echo "  ok  - $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL- $1"; }
check() { # check <desc> <expected_rc> <actual_rc>
  if [ "$2" = "$3" ]; then ok "$1 (rc=$3)"; else bad "$1 (want rc=$2, got $3)"; fi
}
has()  { # has <file> <fixed-string> <desc>
  if grep -qF "$2" "$1"; then ok "$3"; else bad "$3 (missing '$2' in $1)"; fi
}
hasnt() { # hasnt <file> <fixed-string> <desc>
  if grep -qF "$2" "$1"; then bad "$3 (unexpected '$2' in $1)"; else ok "$3"; fi
}

cleanup() {
  if [ "$FAIL" -eq 0 ]; then rm -rf "$WORK"; else echo "WORK preserved for debugging: $WORK"; fi
}
trap cleanup EXIT

[ -x "$CARL" ] || { echo "carl binary missing at $CARL"; exit 1; }

ONION=m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion
MD=$(printf 'b%.0s' $(seq 64))     # requested model digest
MD2=$(printf 'c%.0s' $(seq 64))    # different model
RP=$(printf 'a%.0s' $(seq 64))     # run profile
RP2=$(printf 'd%.0s' $(seq 64))    # different run profile
S=$(printf 'e%.0s' $(seq 64))      # sticky session key
SK1=0000000000000000000000000000000000000000000000000000000000000001
SK2=0000000000000000000000000000000000000000000000000000000000000002
SK3=0000000000000000000000000000000000000000000000000000000000000003
SK5=0000000000000000000000000000000000000000000000000000000000000005
SK6=0000000000000000000000000000000000000000000000000000000000000006
SK7=0000000000000000000000000000000000000000000000000000000000000007
NOW=$(date +%s)
EXP=$((NOW + 86400))
PAST=$((NOW - 3600))
cd "$WORK" || exit 1

echo "== 0. pool: sign offers =="
# a: free, MD, tools chat+code, vp standard, conc 2, ctx 32768
$CARL offer-sign --endpoint "$ONION" --run-profile-id "$RP" --model-digest "$MD" \
  --tool chat --tool code --verification-profile standard --concurrency 2 \
  --context-limit 32768 --expires-at "$EXP" --sk "$SK1" --out a.btr >/dev/null 2>&1
check "sign free offer a" 0 $?
# b: paid 5 usdc, MD, vp standard, conc 4, ctx 8192
$CARL offer-sign --endpoint "$ONION" --run-profile-id "$RP" --model-digest "$MD" \
  --verification-profile standard --concurrency 4 --context-limit 8192 \
  --price 5 --currency usdc --payout bc1qpaym…0002 --expires-at "$EXP" --sk "$SK2" --out b.btr >/dev/null 2>&1
check "sign paid offer b" 0 $?
# c: free, DIFFERENT model MD2
$CARL offer-sign --endpoint "$ONION" --run-profile-id "$RP" --model-digest "$MD2" \
  --verification-profile standard --concurrency 1 --context-limit 4096 \
  --expires-at "$EXP" --sk "$SK3" --out c.btr >/dev/null 2>&1
check "sign other-model offer c" 0 $?
# x: free, MD, EXPIRED
$CARL offer-sign --endpoint "$ONION" --run-profile-id "$RP" --model-digest "$MD" \
  --verification-profile standard --concurrency 1 --context-limit 4096 \
  --expires-at "$PAST" --sk "$SK5" --out x.btr >/dev/null 2>&1
check "sign expired offer x" 0 $?
# c2: paid 1 usdc, MD (second paid worker for sticky/warm pools)
$CARL offer-sign --endpoint "$ONION" --run-profile-id "$RP" --model-digest "$MD" \
  --verification-profile standard --concurrency 2 --context-limit 32768 \
  --price 1 --currency usdc --payout bc1qpaym…0006 --expires-at "$EXP" --sk "$SK6" --out c2.btr >/dev/null 2>&1
check "sign paid offer c2" 0 $?
# d2: free, MD, tools [chat] ONLY (missing 'code')
$CARL offer-sign --endpoint "$ONION" --run-profile-id "$RP" --model-digest "$MD" \
  --tool chat --verification-profile standard --concurrency 1 --context-limit 4096 \
  --expires-at "$EXP" --sk "$SK7" --out d2.btr >/dev/null 2>&1
check "sign tool-limited offer d2" 0 $?

wk() { $CARL offer-show "$1" | awk '$1=="worker_key:"{print $2; exit}'; }
WK1=$(wk a.btr); WK2=$(wk b.btr); WK3=$(wk c.btr); WK5=$(wk x.btr); WK6=$(wk c2.btr); WK7=$(wk d2.btr)
[ -n "$WK1" ] && [ "$WK1" != "$WK2" ] && ok "worker keys distinct" || bad "worker key extraction ($WK1/$WK2)"

echo "== 1. happy path: exact model match =="
$CARL schedule --model-digest "$MD" --offer a.btr --capacity "$WK1=0" >o1 2>&1
check "schedule picks eligible worker" 0 $?
has o1 "scheduled:          true" "scheduled=true"
has o1 "worker_key:         $WK1" "worker_key echoed"
has o1 "is_sticky:          false" "is_sticky=false (no session)"
has o1 "is_warm_preference: false" "is_warm_preference=false"
has o1 "context_headroom:   32256" "headroom = ctx 32768 - (used 0 + reserve 512)"
has o1 "queue_class:        interactive" "queue_class echoed"
has o1 "endpoint:           $ONION" "endpoint echoed"

echo "== 2. warm preference beats pool order =="
$CARL schedule --model-digest "$MD" --offer b.btr --offer c2.btr \
  --billing paid --price-ceiling 5 --currency usdc \
  --capacity "$WK2=0" --capacity "$WK6=0" >o2 2>&1
check "cold pool: first in pool order wins" 0 $?
has o2 "worker_key:         $WK2" "pool-order tie-break (b before c2)"
$CARL schedule --model-digest "$MD" --offer b.btr --offer c2.btr \
  --billing paid --price-ceiling 5 --currency usdc \
  --capacity "$WK2=0" --capacity "$WK6=0" --warm "$WK6" >o2w 2>&1
check "warm pool schedules" 0 $?
has o2w "worker_key:         $WK6" "warm worker preferred over pool order"
has o2w "is_warm_preference: true" "is_warm_preference=true"

echo "== 3. capacity =="
$CARL schedule --model-digest "$MD" --offer a.btr --capacity "$WK1=2" >o3 2>&1
check "in_flight >= concurrency excluded" 3 $?
has o3 "capacity_exhausted: true" "capacity_exhausted flag"
has o3 "excluded:           no_capacity=1" "no_capacity breakdown"
has o3 "all_capacity_only:   true" "all_capacity_only=true"
hasnt o3 "scheduled:" "no silent routing on capacity error"
$CARL schedule --model-digest "$MD" --offer a.btr --capacity "$WK1=1" >o3b 2>&1
check "in_flight < concurrency admitted" 0 $?
$CARL schedule --model-digest "$MD" --offer a.btr >o4 2>&1
check "unknown capacity excluded (fail closed)" 3 $?
has o4 "excluded:           unknown_capacity=1" "unknown_capacity breakdown"
hasnt o4 "all_capacity_only:   true" "unknown is not capacity"

echo "== 4. model exactness + no silent switch =="
$CARL schedule --model-digest "$MD" --offer c.btr --capacity "$WK3=0" >o5 2>&1
check "model mismatch -> capacity error" 3 $?
has o5 "excluded:           model_mismatch=1" "model_mismatch breakdown"
has o5 "total_candidates:   1" "total counted"
hasnt o5 "retry_after_epoch" "no retry hint without expiry"
hasnt o5 "scheduled:" "no fallback to another model"

echo "== 5. expiry + retry hint =="
$CARL schedule --model-digest "$MD" --offer x.btr --capacity "$WK5=0" >o6 2>&1
check "expired offer excluded" 3 $?
has o6 "excluded:           expired=1" "expired breakdown"
has o6 "retry_after_epoch:  $PAST" "retry_after_epoch = earliest expiry"
hasnt o6 "all_capacity_only:   true" "expired is not capacity"
$CARL schedule --model-digest "$MD" --offer x.btr --offer a.btr --capacity "$WK1=0" >o6b 2>&1
check "expired + live: live one scheduled" 0 $?
has o6b "worker_key:         $WK1" "live worker picked"

echo "== 6. billing / price ceiling / currency =="
$CARL schedule --model-digest "$MD" --offer b.btr --capacity "$WK2=0" >o7a 2>&1
check "paid offer under free billing excluded" 3 $?
has o7a "excluded:           billing_not_allowed=1" "billing_not_allowed breakdown"
$CARL schedule --model-digest "$MD" --offer b.btr --billing paid --price-ceiling 4 --currency usdc --capacity "$WK2=0" >o7b 2>&1
check "price over ceiling excluded" 3 $?
has o7b "excluded:           price_over_ceiling=1" "price_over_ceiling breakdown"
$CARL schedule --model-digest "$MD" --offer b.btr --billing paid --price-ceiling 5 --currency eur --capacity "$WK2=0" >o7c 2>&1
check "currency mismatch excluded" 3 $?
has o7c "excluded:           currency_mismatch=1" "currency_mismatch breakdown"
$CARL schedule --model-digest "$MD" --offer b.btr --billing paid --price-ceiling 5 --currency usdc --capacity "$WK2=0" >o7d 2>&1
check "price within ceiling scheduled" 0 $?

echo "== 7. context enforcement =="
$CARL schedule --model-digest "$MD" --offer a.btr --context-used 32000 --output-reserve 512 --capacity "$WK1=0" >o8 2>&1
check "used+reserve <= limit scheduled" 0 $?
has o8 "context_headroom:   256" "headroom = 32768 - 32512"
$CARL schedule --model-digest "$MD" --offer a.btr --context-used 32300 --output-reserve 512 --capacity "$WK1=0" >o8b 2>&1
check "used+reserve > limit excluded" 3 $?
has o8b "excluded:           context_too_small=1" "context_too_small breakdown"

echo "== 8. tools + verification + run profile exactness =="
$CARL schedule --model-digest "$MD" --offer a.btr --tool code --tool chat --tool chat --capacity "$WK1=0" >o9 2>&1
check "CLI sorts+dedupes required tools" 0 $?
$CARL schedule --model-digest "$MD" --offer d2.btr --tool chat --tool code --capacity "$WK7=0" >o9b 2>&1
check "missing tool excluded" 3 $?
has o9b "excluded:           missing_tool=1" "missing_tool breakdown"
$CARL schedule --model-digest "$MD" --offer a.btr --verification-profile strict --capacity "$WK1=0" >o10 2>&1
check "verification mismatch excluded" 3 $?
has o10 "excluded:           verification_mismatch=1" "verification_mismatch breakdown"
$CARL schedule --model-digest "$MD" --offer a.btr --verification-profile any --capacity "$WK1=0" >o10b 2>&1
check "'any' verification opts out" 0 $?
$CARL schedule --model-digest "$MD" --offer a.btr --run-profile-id "$RP2" --capacity "$WK1=0" >o11 2>&1
check "run profile mismatch excluded" 3 $?
has o11 "excluded:           run_profile_mismatch=1" "run_profile_mismatch breakdown"
$CARL schedule --model-digest "$MD" --offer a.btr --run-profile-id "$RP" --capacity "$WK1=0" >o11b 2>&1
check "run profile match scheduled" 0 $?

echo "== 9. tampered signature =="
python3 - a.btr tampered.btr <<'PYEOF'
import sys
data = bytearray(open(sys.argv[1], 'rb').read())
# wire: bencode key "signature" (9:signature) followed by the 64-byte value
# ("64:" prefix + raw BIP-340 sig). Flip one value byte: length preserved so
# the decode stays valid and only the signature verification fails.
key = b'9:signature64:'
i = data.find(key)
assert i >= 0, "signature key not found"
data[i + len(key)] ^= 0x01
open(sys.argv[2], 'wb').write(bytes(data))
PYEOF
check "signature byte tampered" 0 $?
$CARL schedule --model-digest "$MD" --offer tampered.btr --capacity "$WK1=0" >o12 2>&1
check "tampered offer excluded" 3 $?
has o12 "excluded:           bad_signature=1" "bad_signature breakdown"

echo "== 10. sticky multi-turn (across CLI invocations) =="
ST=sticky.btr
$CARL schedule --model-digest "$MD" --offer b.btr --offer c2.btr \
  --billing paid --price-ceiling 5 --currency usdc \
  --capacity "$WK2=0" --capacity "$WK6=0" \
  --session-key "$S" --sticky-file "$ST" >s1 2>&1
check "turn 1 schedules + binds" 0 $?
has s1 "worker_key:         $WK2" "turn 1 -> b (pool order)"
has s1 "is_sticky:          false" "turn 1 not sticky (no prior binding)"
[ -s "$ST" ] && ok "sticky map persisted" || bad "sticky map missing"
$CARL schedule --model-digest "$MD" --offer b.btr --offer c2.btr \
  --billing paid --price-ceiling 5 --currency usdc \
  --capacity "$WK2=0" --capacity "$WK6=0" --warm "$WK6" \
  --session-key "$S" --sticky-file "$ST" >s2 2>&1
check "turn 2 schedules" 0 $?
has s2 "worker_key:         $WK2" "sticky beats warm (b again)"
has s2 "is_sticky:          true" "is_sticky=true"
$CARL schedule --model-digest "$MD" --offer b.btr --offer c2.btr \
  --billing paid --price-ceiling 5 --currency usdc \
  --capacity "$WK2=4" --capacity "$WK6=0" \
  --session-key "$S" --sticky-file "$ST" >s3 2>&1
check "turn 3: sticky worker full -> re-select" 0 $?
has s3 "worker_key:         $WK6" "full sticky worker yields to eligible one"
has s3 "is_sticky:          false" "re-select is not sticky"
echo "garbage not bencode" > "$ST"
$CARL schedule --model-digest "$MD" --offer b.btr \
  --billing paid --price-ceiling 5 --currency usdc --capacity "$WK2=0" \
  --session-key "$S" --sticky-file "$ST" >s4 2>&1
check "corrupt sticky map fails closed" 1 $?

echo "== 11. queue class + arg gates =="
$CARL schedule --model-digest "$MD" --offer a.btr --queue batch --capacity "$WK1=0" >o13 2>&1
check "batch queue scheduled" 0 $?
has o13 "queue_class:        batch" "queue_class=batch echoed"
$CARL schedule --model-digest "$MD" --offer a.btr --queue bogus --capacity "$WK1=0" >/dev/null 2>&1
check "bad queue rejected" 1 $?
$CARL schedule --offer a.btr >/dev/null 2>&1
check "missing --model-digest rejected" 1 $?
$CARL schedule --model-digest "$MD" --offer nosuch.btr >/dev/null 2>&1
check "missing offer file rejected" 1 $?
echo "garbage" > junk.btr
$CARL schedule --model-digest "$MD" --offer junk.btr >/dev/null 2>&1
check "malformed offer rejected" 1 $?
$CARL schedule --model-digest "$MD" --offer a.btr --session-key "$S" >/dev/null 2>&1
check "--session-key without --sticky-file rejected" 1 $?
$CARL schedule --model-digest "$MD" --offer a.btr --sticky-file "$ST" >/dev/null 2>&1
check "--sticky-file without --session-key rejected" 1 $?
$CARL schedule --model-digest "$MD" --offer b.btr --billing paid >/dev/null 2>&1
check "--billing paid without ceiling rejected" 1 $?

echo "== 12. mixed pool: full breakdown, no silent reroute =="
$CARL schedule --model-digest "$MD" --offer x.btr --offer a.btr --offer d2.btr \
  --tool chat --tool code --capacity "$WK1=2" >o14 2>&1
check "mixed exclusions -> capacity error" 3 $?
has o14 "total_candidates:   3" "total=3"
has o14 "excluded:           expired=1" "expired counted"
has o14 "excluded:           no_capacity=1" "no_capacity counted"
has o14 "excluded:           missing_tool=1" "missing_tool counted"
has o14 "retry_after_epoch:  $PAST" "retry hint from expired"
hasnt o14 "all_capacity_only:   true" "mixed != capacity-only"
hasnt o14 "scheduled:" "never scheduled on failure"

echo
echo "pass=$PASS fail=$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
echo "SCHEDULER E2E: ALL PASS"
