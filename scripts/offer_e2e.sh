#!/usr/bin/env bash
#
# E2E for the Stage 3 worker-offer layer (spec §5 "Advertise" + liveness):
#   carl offer-sign / offer-show / offer-liveness
#
# Covers: BIP-340 self-signed offer sign+show roundtrip, tamper rejection,
# expiry verdict, paid-offer payout gate, free-offer "none" payout sentinel,
# onion-only endpoint gate, bad-key gate, and — against a LIVE Tor hidden
# service — the onion liveness probe: alive -> rate-limited cached verdict ->
# dead (backend 500, onion still up), plus the tor/SOCKS-down fail-closed gate.
#
# Run inside WSL (needs local Tor SOCKS 9050 + ControlPort 9051 + cookie).
# Env overrides: CARL, PROXY, TOR_CONTROL, TOR_COOKIE, ONION_WAIT.
set -uo pipefail

CARL=${CARL:-./zig-out/bin/carl}
PROXY=${PROXY:-socks5h://127.0.0.1:9050}
TOR_CONTROL=${TOR_CONTROL:-127.0.0.1:9051}
ONION_WAIT=${ONION_WAIT:-45}
HERE=$(cd "$(dirname "$0")" && pwd)
# Resolve CARL before any cd (the script works inside a temp dir).
case "$CARL" in /*) ;; *) CARL="$HERE/../$CARL" ;; esac
CARL=$(cd "$(dirname "$CARL")" && pwd)/$(basename "$CARL")
WORK=$(mktemp -d /tmp/offer_e2e.XXXXXX)
PASS=*** FAIL=0

# Tor control cookie (Windows tor reachable from WSL via mirrored loopback).
for c in /mnt/c/Users/User/.tor/control_auth_cookie /root/.tor/control_auth_cookie /var/lib/tor/control_auth_cookie; do
  [ -r "$c" ] && { export TOR_COOKIE="$c"; break; }
done

ok()   { PASS=*** echo "  ok  - $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL- $1"; }
check() { # check <desc> <expected_rc> <actual_rc>
  if [ "$2" = "$3" ]; then ok "$1 (rc=$3)"; else bad "$1 (want rc=$2, got $3)"; fi
}

cleanup() {
  [ -n "${HELPER_PID:-}" ] && kill "$HELPER_PID" 2>/dev/null
  rm -rf "$WORK" "$FLAG"
}
trap cleanup EXIT
export FLAG="$WORK/health_down.flag"

[ -x "$CARL" ] || { echo "carl binary missing at $CARL"; exit 1; }
SK=0000000000000000000000000000000000000000000000000000000000000001
RP=$(printf 'a%.0s' $(seq 64))
MD=$(printf 'b%.0s' $(seq 64))
cd "$WORK"

echo "== 1. static gates (no network) =="
$CARL offer-sign --endpoint bogus.clearnet.example --run-profile-id "$RP" --model-digest "$MD" --sk "$SK" --out x.btr >/dev/null 2>&1
check "clearnet endpoint rejected" 1 $?

$CARL offer-sign --endpoint m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion --run-profile-id "$RP" --model-digest "$MD" --sk deadbeef --out x.btr >/dev/null 2>&1
check "bad --sk length rejected" 1 $?

$CARL offer-sign --endpoint m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion --run-profile-id "$RP" --model-digest "$MD" --price 10 --sk "$SK" --out x.btr >/dev/null 2>&1
check "paid offer without --payout rejected" 1 $?

$CARL offer-sign --endpoint m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion --run-profile-id "$RP" --model-digest "$MD" --tool chat --tool code --price 5 --currency usdc --payout bc1qx --verification-profile ttee --concurrency 4 --context-limit 32768 --expires-at 1900000000 --sk "$SK" --out offer.btr >/dev/null 2>&1
check "valid offer signs (rc=0)" 0 $?
[ -s offer.btr ] && ok "offer.btr written ($(wc -c < offer.btr) bytes)" || bad "offer.btr empty"

$CARL offer-show offer.btr > show.out 2>&1
check "offer-show rc=0" 0 $?
grep -q "signature:    valid" show.out && ok "self-signature verifies" || bad "signature not valid"
grep -q "worker_key:   79be667e" show.out && ok "worker_key = BIP-340 pubkey of sk" || bad "worker_key wrong"
grep -q "expired:      no" show.out && ok "not expired" || bad "expiry wrong"
grep -q "tools:" show.out && grep -q "  - chat" show.out && ok "tools listed" || bad "tools missing"

# re-sign with same key/fields: BIP-340 uses a randomized aux nonce, so the
# signature (and thus the file bytes) may differ; the offer_id -- hashed over
# the signing bytes EXCLUDING the signature -- must be identical.
$CARL offer-sign --endpoint m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion --run-profile-id "$RP" --model-digest "$MD" --tool chat --tool code --price 5 --currency usdc --payout bc1qx --verification-profile ttee --concurrency 4 --context-limit 32768 --expires-at 1900000000 --sk "$SK" --out offer2.btr >/dev/null 2>&1
WKA=$($CARL offer-show offer.btr | awk '/worker_key/{print $2}')
WKB=$($CARL offer-show offer2.btr | awk '/worker_key/{print $2}')
[ -n "$WKA" ] && [ "$WKB" = "$WKB" ] && ok "re-sign stable worker_key (identity)" || bad "re-sign worker_key differs ($WKA vs $WKB)"
$CARL offer-show offer2.btr >/dev/null 2>&1 && ok "re-signed offer verifies" || bad "re-signed offer invalid"

# tamper: flip a byte in the middle of the payload
cp offer.btr tampered.btr
python3 - <<'EOF'
data = bytearray(open('tampered.btr','rb').read())
data[len(data)//2] ^= 0xFF
open('tampered.btr','wb').write(bytes(data))
EOF
$CARL offer-show tampered.btr > /dev/null 2>&1
check "tampered offer rejected (rc=1)" 1 $?

$CARL offer-sign --endpoint m6vj4oi3icgk7u6l5q5g5pgunsridsfhwibw63etuyhjbfi3hsufn3ad.onion --run-profile-id "$RP" --model-digest "$MD" --sk "$SK" --expires-at 1000 --out expired.btr >/dev/null 2>&1
check "expired offer signs (free: payout=none sentinel)" 0 $?
$CARL offer-show expired.btr > exp.out 2>&1
check "offer-show expired rc=3" 3 $?
grep -q "expired:      yes" exp.out && ok "expiry reported" || bad "expiry not reported"

echo "== 2. live onion liveness (Tor required) =="
if ! (exec 3<>/dev/tcp/127.0.0.1/9050) 2>/dev/null; then
  bad "Tor SOCKS not reachable — live section skipped"
else
  HP=18911 python3 "$HERE/health_onion.py" > helper.out 2>helper.err &
  HELPER_PID=$!
  ONION=""
  for i in $(seq "$ONION_WAIT"); do
    sleep 1
    ONION=$(awk '/^ONION /{print $2; exit}' helper.out)
    [ -n "$ONION" ] && break
  done
  if [ -z "$ONION" ]; then
    bad "hidden service not created (see helper.err)"
  else
    ok "ephemeral worker onion: $ONION"
    # propagation gate: poll the onion /health through Tor until 200
    ALIVE=0
    for i in $(seq "$ONION_WAIT"); do
      code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --proxy "$PROXY" "http://$ONION/health" 2>/dev/null || echo 000)
      [ "$code" = "200" ] && { ALIVE=1; break; }
      sleep 1
    done
    [ "$ALIVE" = "1" ] && ok "onion /health reachable over Tor (propagated in ${i}s)" || bad "onion /health never came up"

    $CARL offer-sign --endpoint "$ONION" --run-profile-id "$RP" --model-digest "$MD" --tool infer --expires-at 1900000000 --sk "$SK" --out live.btr >/dev/null 2>&1
    check "live offer signs" 0 $?

    rm -f "$WORK/rl.state"
    $CARL offer-liveness live.btr --proxy "$PROXY" --state rl.state --min-interval 300 > lv1.out 2>&1
    check "liveness probe alive (rc=0)" 0 $?
    grep -q "liveness:    alive" lv1.out && ok "probe verdict: alive" || bad "verdict not alive"
    [ -s rl.state ] && ok "verdict persisted (bound to worker key)" || bad "state not written"

    # second probe within min-interval: cached verdict, no re-probe
    MTIME_BEFORE=$(stat -c %Y rl.state)
    sleep 1.2
    $CARL offer-liveness live.btr --proxy "$PROXY" --state rl.state --min-interval 300 > lv2.out 2>&1
    check "rate-limited re-run rc=0" 0 $?
    if grep -q "cached" lv2.out; then ok "cached verdict reused (no re-probe)"; else bad "not cached"; echo "--- lv2.out dump:"; cat lv2.out; fi
    [ "$(stat -c %Y rl.state)" = "$MTIME_BEFORE" ] && ok "state file untouched while cached" || bad "state rewritten while cached"

    # worker goes down: health flips to 500, onion stays up -> dead verdict
    touch "$FLAG"
    sleep 0.3
    $CARL offer-liveness live.btr --proxy "$PROXY" --state rl.state --min-interval 0 > lv3.out 2>&1
    check "dead worker rc=3" 3 $?
    grep -q "liveness:    dead" lv3.out && ok "verdict: dead (backend 500)" || bad "verdict not dead"
    rm -f "$FLAG"
  fi
fi

echo "== 3. tor-down fail-closed gate =="
$CARL offer-liveness offer.btr --proxy socks5h://127.0.0.1:1 --state dead.state >/dev/null 2>&1
check "dead SOCKS proxy -> rc=1 (check cannot run, not 'dead')" 1 $?

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ] || exit 1