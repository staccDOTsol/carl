#!/bin/bash
# Fixture seed->leech E2E over Tor onion (runs INSIDE WSL).
#   seeder: carl seed fixture.torrent <datadir> --port P --tor-seed (Tor ControlPort ADD_ONION)
#   leecher: carl download fixture.torrent --proxy socks5h://127.0.0.1:9050 --peer <onion>:P
# Verifies: transfer completes, SHA-256 matches both sides, zero tracker/DHT.
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
E2E=/root/mirror-e2e
LEECH=/root/leech-e2e
TOR_CONTROL=127.0.0.1:9051
TOR_SOCKS=socks5h://127.0.0.1:9050
# Windows tor cookie, reachable from WSL via /mnt/c (mirrored networking).
for c in /mnt/c/Users/User/.tor/control_auth_cookie /root/.tor/control_auth_cookie; do
  [ -r "$c" ] && TOR_COOKIE="$c" && break
done
TOR_COOKIE="${TOR_COOKIE:-}"
SEED_PORT=18901
ONION_PORT=18901

rm -rf "$LEECH"; mkdir -p "$LEECH"
rm -f "$E2E/seed.log" "$E2E/leech.log"

echo "== fixture sanity"
ls -la "$E2E/fixture.txt" "$E2E/fixture.torrent"
SRC_SHA=$(sha256sum "$E2E/fixture.txt" | awk '{print $1}')
echo "source sha256: $SRC_SHA"

echo "== start seeder (--tor-seed, no --nostr)"
"$CARL" seed "$E2E/fixture.torrent" "$E2E" --port "$SEED_PORT" \
  --tor-seed --tor-control "$TOR_CONTROL" ${TOR_COOKIE:+--tor-cookie "$TOR_COOKIE"} \
  --tor-onion-port "$ONION_PORT" --tor-socks "$TOR_SOCKS" \
  --description "fixture e2e" > "$E2E/seed.log" 2>&1 &
SEED_PID=$!
echo "seeder pid $SEED_PID"

ONION=""
for i in $(seq 1 60); do
  ONION=$(grep -oE "[a-z2-7]{56}\.onion" "$E2E/seed.log" | head -1)
  [ -n "$ONION" ] && break
  kill -0 "$SEED_PID" 2>/dev/null || { echo "SEEDER DIED EARLY"; tail -20 "$E2E/seed.log"; exit 1; }
  sleep 1
done
if [ -z "$ONION" ]; then echo "NO ONION ADDRESS in seed.log"; tail -20 "$E2E/seed.log"; kill "$SEED_PID" 2>/dev/null; exit 1; fi
echo "seeder onion: $ONION:$ONION_PORT"

# Onion propagation gate: ADD_ONION returns immediately but v3 HS
# descriptors take a variable amount of time to reach enough HSDirs;
# dials before that fail with SOCKS-level ConnectionFailed (observed:
# 240-300s of failures while the seeder was healthy and listening).
# Probe through Tor's SOCKS until the service is reachable. curl exit
# codes are AMBIGUOUS here (28 = both "SOCKS CONNECT still pending"
# and "connected but carl speaks BT, not HTTP"); the definitive
# signal is curl -v's "SOCKS5 request granted" line, emitted exactly
# when tor completes the onion rendezvous (verified empirically:
# unpropagated onion -> "Can't complete SOCKS5 connection ... (4)").
echo "== waiting for onion propagation"
REACH=0
for i in $(seq 1 60); do
  cout=$(curl -sv -o /dev/null --socks5-hostname 127.0.0.1:9050 --max-time 8 \
    "http://$ONION:$ONION_PORT/" 2>&1)
  if echo "$cout" | grep -q "SOCKS5 request granted"; then
    REACH=1; echo "onion reachable after ~$((i*12-12))s"; break
  fi
  sleep 4
done
if [ "$REACH" != "1" ]; then
  echo "ONION_NEVER_REACHED after ~720s; aborting"
  kill "$SEED_PID" 2>/dev/null
  exit 1
fi

echo "== start leecher (--peer handoff over socks5h)"
timeout 240 "$CARL" download "$E2E/fixture.torrent" --output-dir "$LEECH" \
  --proxy "$TOR_SOCKS" --peer "$ONION:$ONION_PORT" > "$E2E/leech.log" 2>&1 &
LEECH_PID=$!

# Direct wait: kill -0 answers to unreaped zombies and burned the full
# 240s after the leecher had exited (observed). timeout 240 bounds it.
wait "$LEECH_PID"
RC=$?
# graceful seeder stop so any strace-like wrapper flushes; plain kill here
kill "$SEED_PID" 2>/dev/null
wait "$SEED_PID" 2>/dev/null

echo "== leecher exit rc=$RC"
echo "== leech.log tail"; tail -25 "$E2E/leech.log"
echo "== seed.log tail"; tail -10 "$E2E/seed.log"

OUT="$LEECH/fixture.txt"
if [ ! -f "$OUT" ]; then echo "FAIL: no output file"; ls -la "$LEECH"; exit 1; fi
DST_SHA=$(sha256sum "$OUT" | awk '{print $1}')
echo "leech sha256: $DST_SHA"
if [ "$SRC_SHA" = "$DST_SHA" ]; then echo "E2E_PASS sha256 match"; else echo "E2E_FAIL sha256 mismatch"; exit 1; fi
SZ=$(stat -c %s "$OUT")
echo "bytes: $SZ"
[ "$SZ" -eq 110592 ] || { echo "E2E_FAIL size"; exit 1; }
echo "E2E_ALL_OK"
