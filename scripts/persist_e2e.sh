#!/bin/bash
# Persistent-key E2E: seeder restarts keep the same .onion; leech verifies sha256.
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
E2E=/root/mirror-e2e
KEY=$E2E/seed-onion-key.txt
TOR_CONTROL=127.0.0.1:9051
TOR_SOCKS=socks5h://127.0.0.1:9050
SEED_PORT=18902
ONION_PORT=18902
TOR_COOKIE=""
for c in /mnt/c/Users/User/.tor/control_auth_cookie /root/.tor/control_auth_cookie; do
  [ -r "$c" ] && TOR_COOKIE="$c" && break
done

rm -f "$KEY" "$E2E/persist-seed.log" "$E2E/persist-seed2.log"

start_seeder() {
  local logf=$1
  "$CARL" seed "$E2E/fixture.torrent" "$E2E" --port "$SEED_PORT" \
    --tor-seed --tor-control "$TOR_CONTROL" ${TOR_COOKIE:+--tor-cookie "$TOR_COOKIE"} \
    --tor-onion-port "$ONION_PORT" --tor-socks "$TOR_SOCKS" --tor-key "$KEY" \
    > "$logf" 2>&1 &
  echo $!
}

get_onion() { grep -oE "[a-z2-7]{56}\.onion" "$1" | head -1; }

echo "== run 1 (fresh key -> file)"
PID1=$(start_seeder "$E2E/persist-seed.log")
A=""
for i in $(seq 1 60); do A=$(get_onion "$E2E/persist-seed.log"); [ -n "$A" ] && break; sleep 1; done
[ -n "$A" ] || { echo FAIL1-no-onion; tail -15 "$E2E/persist-seed.log"; exit 1; }
[ -f "$KEY" ] && echo "key file written: yes" || { echo FAIL1-no-keyfile; exit 1; }
sleep 2; kill "$PID1" 2>/dev/null; wait "$PID1" 2>/dev/null
echo "onion A: $A"

echo "== run 2 (same key -> same onion?)"
sleep 3
PID2=$(start_seeder "$E2E/persist-seed2.log")
B=""
for i in $(seq 1 60); do B=$(get_onion "$E2E/persist-seed2.log"); [ -n "$B" ] && break; sleep 1; done
[ -n "$B" ] || { echo FAIL2-no-onion; tail -15 "$E2E/persist-seed2.log"; kill "$PID2" 2>/dev/null; exit 1; }
echo "onion B: $B"
if [ "$A" = "$B" ]; then echo "PERSIST_OK same onion across restart"; else echo "PERSIST_FAIL address changed"; kill "$PID2" 2>/dev/null; exit 1; fi

echo "== leech from persistent onion"
LEECH=/root/leech-persist
rm -rf "$LEECH"; mkdir -p "$LEECH"
timeout 240 "$CARL" download "$E2E/fixture.torrent" --output-dir "$LEECH" \
  --proxy "$TOR_SOCKS" --peer "$B:$ONION_PORT" > "$E2E/persist-leech.log" 2>&1 &
LP=$!
RC=1
for i in $(seq 1 240); do
  kill -0 "$LP" 2>/dev/null || { wait "$LP"; RC=$?; break; }
  sleep 1
done
kill -0 "$LP" 2>/dev/null && { kill "$LP"; wait "$LP" 2>/dev/null; RC=99; }
kill "$PID2" 2>/dev/null; wait "$PID2" 2>/dev/null
echo "leech rc=$RC"
tail -6 "$E2E/persist-leech.log"
SRC_SHA=$(sha256sum "$E2E/fixture.txt" | awk '{print $1}')
DST_SHA=$(sha256sum "$LEECH/fixture.txt" 2>/dev/null | awk '{print $1}')
echo "src=$SRC_SHA dst=$DST_SHA"
[ "$RC" = 0 ] && [ "$SRC_SHA" = "$DST_SHA" ] && echo "PERSIST_E2E_ALL_OK" || { echo PERSIST_E2E_FAIL; exit 1; }
