#!/bin/bash
# Network-trace E2E (spec §8.1 Stage 1 evidence): run a FULL seed->leech
# transfer over Tor hidden services while tracing every socket syscall on
# BOTH carl processes, proving:
#   * zero clearnet egress from carl itself (all connects are loopback to
#     the local Tor SOCKS/control ports; onion resolution happens inside
#     Tor via remote DNS — no local DNS traffic from carl)
#   * inbound seeding reaches the seeder only via Tor's loopback handoff
#   * payload integrity (SHA-256) — the data really went over the onion
#
# Per-socket accounting:
#   * strace -f -e connect/sendto/sendmsg/bind/listen/accept on BOTH the
#     seeder and leecher processes (every syscall-level socket the app opens)
#   * tcpdump capture on WSL `lo` (payload-level corroboration; the WSL VM's
#     eth2 housekeeping ARP/IGMP/NTP noise is excluded by capturing lo only)
# PASS criteria:
#   * every AF_INET connect() destination is 127.0.0.1:9050 (SOCKS) or
#     127.0.0.1:9051 (Tor control) — the only egress is the loopback
#     handoff to the local Tor process
#   * no AF_INET6 connect, no non-loopback UDP sendto/sendmsg
#   * pcap: >=1 BitTorrent handshake packet, zero non-loopback packets
#   * transfer still completes with matching SHA-256 (payload went over onion)
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
E2E=/root/mirror-e2e
NT=/root/nettrace
LEECH=/root/leech-nettrace
SEED_PORT=18901
TOR_CONTROL=127.0.0.1:9051
TOR_SOCKS=socks5h://127.0.0.1:9050
BAD=0

for c in /mnt/c/Users/User/.tor/control_auth_cookie /root/.tor/control_auth_cookie; do
  [ -r "$c" ] && TOR_COOKIE="$c" && break
done
TOR_COOKIE="${TOR_COOKIE:-}"

rm -rf "$NT" "$LEECH"; mkdir -p "$NT" "$LEECH"
rm -f "$E2E/seed-nt.log" "$E2E/leech-nt.log"

echo "== fixture sanity"
SRC_SHA=$(sha256sum "$E2E/fixture.txt" | awk '{print $1}')
echo "source sha256: $SRC_SHA"

echo "== tcpdump (best effort, loopback only)"
TCPDUMP_PID=""
if command -v tcpdump >/dev/null 2>&1; then
  # Interface choice: WSL2 mirrored networking puts 127.0.0.1 traffic on
  # `loopback0`, NOT `lo` (verified: tcpdump -ni lo captured 0 packets
  # while -ni any showed them on loopback0). "any" also grabs the VM's
  # eth2 housekeeping (ARP/IGMP/NTP from 192.168.2.10) which is NOT carl
  # egress, so pick the loopback LIF explicitly.
  IFACE=""
  if ip link show loopback0 >/dev/null 2>&1; then IFACE=loopback0
  elif ip link show lo >/dev/null 2>&1; then IFACE=lo; fi
  if [ -z "$IFACE" ]; then
    echo "no loopback interface found; tcpdump skipped"
  else
    echo "capture interface: $IFACE"
    tcpdump -ni "$IFACE" -w "$NT/session.pcap" >/dev/null 2>&1 &
    TCPDUMP_PID=$!
    sleep 1
    if ! kill -0 "$TCPDUMP_PID" 2>/dev/null; then
      echo "tcpdump unavailable; strace accounting only"; TCPDUMP_PID=""
    fi
  fi
else
  echo "no tcpdump; strace accounting only"
fi

echo "== start seeder under strace"
strace -f -qq -e trace=connect,bind,listen,accept,sendto,sendmsg \
  -o "$NT/seed.trace" \
  "$CARL" seed "$E2E/fixture.torrent" "$E2E" --port "$SEED_PORT" \
  --tor-seed --tor-control "$TOR_CONTROL" ${TOR_COOKIE:+--tor-cookie "$TOR_COOKIE"} \
  --tor-onion-port "$SEED_PORT" --tor-socks "$TOR_SOCKS" \
  --description "nettrace e2e" > "$E2E/seed-nt.log" 2>&1 &
SEED_PID=$!
echo "seeder pid $SEED_PID"

ONION=""
for i in $(seq 1 60); do
  ONION=$(grep -oE "[a-z2-7]{56}\.onion" "$E2E/seed-nt.log" | head -1)
  [ -n "$ONION" ] && break
  kill -0 "$SEED_PID" 2>/dev/null || { echo "SEEDER DIED EARLY"; tail -20 "$E2E/seed-nt.log"; exit 1; }
  sleep 1
done
[ -n "$ONION" ] || { echo "NO ONION in seed log"; tail -20 "$E2E/seed-nt.log"; kill "$SEED_PID" 2>/dev/null; exit 1; }
echo "seeder onion: $ONION:$SEED_PORT"

# Onion propagation gate: ADD_ONION returns immediately but v3 HS
# descriptors take a variable amount of time to reach enough HSDirs;
# dials before that fail with SOCKS-level errors (observed: 240-300s
# of ConnectionFailed while the seeder was healthy and listening).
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
    "http://$ONION:$SEED_PORT/" 2>&1)
  if echo "$cout" | grep -q "SOCKS5 request granted"; then
    REACH=1; echo "onion reachable after ~$((i*12-12))s"; break
  fi
  sleep 4
done
if [ "$REACH" != "1" ]; then
  echo "ONION_NEVER_REACHED after 300s; aborting (seeder healthy, propagation stalled)"
  SEED_CARL_PID=$(pgrep -P "$SEED_PID" 2>/dev/null | head -1)
  [ -n "$SEED_CARL_PID" ] && kill -INT "$SEED_CARL_PID" 2>/dev/null
  [ -n "$TCPDUMP_PID" ] && { kill -INT "$TCPDUMP_PID" 2>/dev/null; wait "$TCPDUMP_PID" 2>/dev/null; }
  exit 1
fi

echo "== start leecher under strace"
strace -f -qq -e trace=connect,bind,listen,accept,sendto,sendmsg \
  -o "$NT/leech.trace" \
  timeout 300 "$CARL" download "$E2E/fixture.torrent" --output-dir "$LEECH" \
  --proxy "$TOR_SOCKS" --peer "$ONION:$SEED_PORT" > "$E2E/leech-nt.log" 2>&1 &
LEECH_PID=$!

# Direct wait (no kill -0 polling: an unreaped zombie child answers to kill -0
# and the old polling loop burned the full 240s after the leecher had exited).
wait "$LEECH_PID"
RC=$?
echo "leecher exited rc=$RC"
sleep 2
# Graceful seeder stop: SIGINT carl itself (child of the strace pid) so
# strace sees its tracee exit, flushes its buffer and terminates on its
# own — a bare SIGKILL to strace loses the buffered tail (accept lines).
# strace ignores SIGTERM while attached (verified empirically), so the
# SIGKILL below is only the fallback if carl refuses to die.
SEED_CARL_PID=$(pgrep -P "$SEED_PID" 2>/dev/null | head -1)
if [ -n "$SEED_CARL_PID" ]; then kill -INT "$SEED_CARL_PID" 2>/dev/null; fi
for i in 1 2 3 4 5 6 7 8 9 10; do
  kill -0 "$SEED_PID" 2>/dev/null || break
  sleep 1
done
kill -9 "$SEED_PID" 2>/dev/null; wait "$SEED_PID" 2>/dev/null
[ -n "$TCPDUMP_PID" ] && { kill -INT "$TCPDUMP_PID" 2>/dev/null; wait "$TCPDUMP_PID" 2>/dev/null; }

echo "== payload check"
if [ -f "$LEECH/fixture.txt" ]; then
  LEECH_SHA=$(sha256sum "$LEECH/fixture.txt" | awk '{print $1}')
  echo "leech sha256: $LEECH_SHA"
  if [ "$LEECH_SHA" = "$SRC_SHA" ]; then echo "PAYLOAD_OK"; else echo "PAYLOAD_MISMATCH"; BAD=1; fi
else
  echo "NO PAYLOAD FILE"; BAD=1
fi
[ "$RC" = "0" ] || { echo "LEECHER_RC_FAIL rc=$RC"; tail -20 "$E2E/leech-nt.log"; BAD=1; }

audit() {
  local f="$1" name="$2" bad=0
  echo "== $name socket accounting ($f)"
  local fams dests udp inet6
  fams=$(grep -oE "connect\([0-9]+, \{sa_family=AF_[A-Z0-9]+" "$f" 2>/dev/null | grep -oE "AF_[A-Z0-9]+" | sort | uniq -c)
  echo "  connect families:"
  echo "${fams:-      (none)}" | sed 's/^/    /'
  inet6=$(echo "$fams" | grep -c "AF_INET6" || true)
  [ "${inet6:-0}" != "0" ] && { echo "  AF_INET6 CONNECTS PRESENT"; bad=1; }
  dests=$(grep -oE 'connect\([0-9]+, \{sa_family=AF_INET, sin_port=htons\([0-9]+\), sin_addr=inet_addr\("[0-9.]+"\)' "$f" 2>/dev/null \
    | sed -E 's/.*sin_port=htons\(([0-9]+)\).*inet_addr\("([0-9.]+)"\)/\2:\1/' | sort | uniq -c)
  echo "  AF_INET connect destinations:"
  if [ -z "$dests" ]; then echo "    (none)"; else echo "$dests" | sed 's/^/    /'; fi
  while read -r cnt dest; do
    [ -z "$dest" ] && continue
    case "$dest" in
      127.0.0.1:9050|127.0.0.1:9051) ;;  # tor SOCKS / control handoff
      *) echo "    NON-LOOPBACK EGRESS: $dest x$cnt"; bad=1 ;;
    esac
  done <<< "$dests"
  udp=$(grep -E "sendto|sendmsg" "$f" 2>/dev/null | grep -oE 'sin_addr=inet_addr\("[0-9.]+"\)|sun_path="[^"]*"' | sort | uniq -c)
  echo "  UDP sendto/sendmsg targets:"
  if [ -z "$udp" ]; then echo "    (none)"; else
    echo "$udp" | sed 's/^/    /'
    echo "$udp" | grep -v '127\.0\.0\.1' | grep -q . && { echo "  NON-LOOPBACK UDP"; bad=1; }
  fi
  local acc
  acc=$(grep -c 'accept' "$f" 2>/dev/null || true)
  echo "  accept() calls: ${acc:-0}"
  return $bad
}
echo "---- per-socket audit"
audit "$NT/seed.trace" seeder || BAD=1
audit "$NT/leech.trace" leecher || BAD=1

echo "== tcpdump payload corroboration (loopback capture)"
if [ -s "$NT/session.pcap" ]; then
  TOTAL=$(tcpdump -nr "$NT/session.pcap" 2>/dev/null | wc -l)
  BT=$(tcpdump -A -nr "$NT/session.pcap" 2>/dev/null | grep -c "BitTorrent")
  P9050=$(tcpdump -nr "$NT/session.pcap" "port 9050" 2>/dev/null | wc -l)
  P18901=$(tcpdump -nr "$NT/session.pcap" "port 18901" 2>/dev/null | wc -l)
  NONLO=$(tcpdump -nr "$NT/session.pcap" 2>/dev/null | grep -vc "127\.0\.0\.1\|::1\|0\.0\.0\.0")
  echo "packets total=$TOTAL bittorrent-handshake=$BT port9050=$P9050 port18901=$P18901 non-loopback=$NONLO"
  if [ "$BT" -ge 1 ] && [ "$NONLO" = "0" ]; then
    echo "PCAP_PASS (BT handshake on loopback, zero non-loopback)"
  else
    echo "PCAP_FAIL"; BAD=1
  fi
else
  echo "(no pcap capture)"
fi

if [ "$BAD" = "0" ]; then
  echo "NETTRACE_PASS zero clearnet egress (discovery+payload via Tor loopback only)"
else
  echo "NETTRACE_FAIL clearnet egress or payload failure observed"
  exit 1
fi
