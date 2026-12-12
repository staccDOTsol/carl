#!/bin/bash
# Tor-down behavior E2E (spec §8.1 Stage 1): seeder AND leecher must fail
# closed with structured errors when the Tor control port / SOCKS are
# unreachable — no silent clearnet fallback, no infinite hang.
#
# Phases:
#   1. dead-port simulation (SOCKS 9999, control 9998): fast structured errors
#   2. REAL Tor kill (taskkill tor.exe): same structured errors on the real ports
#   3. mid-run Tor death: leecher with a dead onion peer + live Tor keeps
#      retrying (peer down, route up); after Tor is killed the zero-peer
#      rediscovery guard must fail closed with a structured error (<= ~60s)
#   4. Tor restart + positive control: seed->leech E2E passes again
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
E2E=/root/mirror-e2e
TD=/root/tordown
TOR_CONTROL=127.0.0.1:9051
TOR_SOCKS=socks5h://127.0.0.1:9050
DEAD_SOCKS=socks5h://127.0.0.1:9999
DEAD_CONTROL=127.0.0.1:9998
ONION=6p2kslhj4rpd65orst5kv2ts3e2ikgdwmok7nsfsced355zntdjmylid.onion
FAIL=0

# zombie-safe liveness check (kill -0 answers to unreaped zombies)
alive() {
  kill -0 "$1" 2>/dev/null || return 1
  local st; st=$(ps -o stat= -p "$1" 2>/dev/null | tr -d ' ')
  case "$st" in Z*) return 1 ;; esac
  return 0
}

# Kill tor and VERIFY it is dead. NOTE: under WSL the double-slash MSYS
# escape (//F) is passed literally and taskkill rejects it (verified:
# "ERROR: Invalid argument/option - '//F'") -- single slashes are correct
# here because WSL does no path conversion. Retry loop covers a
# TorWatchdog schtask resurrecting tor mid-test.
kill_tor() {
  local i
  for i in 1 2 3 4 5; do
    taskkill.exe /F /IM tor.exe >/dev/null 2>&1
    local ok=0 j
    for j in $(seq 1 10); do
      sleep 1
      tor_alive || { ok=1; break; }
    done
    [ "$ok" = "1" ] && return 0
  done
  return 1
}

# Start tor WITHOUT blocking. start-tor.cmd runs tor in the FOREGROUND, so
# `cmd.exe /c start-tor.cmd` blocks until tor exits -- which never happens
# (verified: it froze this script twice mid-run; the WSL-side interop wrapper
# had to be killed by hand to proceed). Launch it in the background and poll
# tor_alive instead; killing the WSL-side wrapper leaves the Windows tor
# running (verified), so a stray wrapper after success is harmless.
start_tor() {
  tor_alive && return 0
  cmd.exe /c 'C:\Users\User\tools\tor-bundle\start-tor.cmd' >/dev/null 2>&1 &
  local cp=$!
  local i
  for i in $(seq 1 24); do
    tor_alive && return 0
    sleep 5
  done
  kill "$cp" 2>/dev/null
  return 1
}

rm -rf "$TD"; mkdir -p "$TD"

tor_alive() { curl -s --socks5-hostname 127.0.0.1:9050 --max-time 15 https://check.torproject.org/api/ip 2>/dev/null | grep -q '"IsTor":true'; }

echo "================ phase 1: dead-port simulation"
echo "== 1a. leecher, dead SOCKS -> expect rc=1 + structured fail-closed error"
timeout 30 "$CARL" download "$E2E/fixture.torrent" --output-dir "$TD/p1" \
  --proxy "$DEAD_SOCKS" --peer "$ONION:18901" > "$TD/p1.log" 2>&1
RC=$?
echo "rc=$RC"; cat "$TD/p1.log"
[ "$RC" = "1" ] && grep -q "failing closed" "$TD/p1.log" \
  && echo "PHASE1A_PASS" || { echo "PHASE1A_FAIL"; FAIL=1; }

echo "== 1b. seeder, dead control port -> expect rc=1 + structured error"
timeout 30 "$CARL" seed "$E2E/fixture.torrent" "$TD" --port 18911 \
  --tor-seed --tor-control "$DEAD_CONTROL" --tor-socks "$DEAD_SOCKS" \
  > "$TD/p1b.log" 2>&1
RC=$?
echo "rc=$RC"; cat "$TD/p1b.log"
[ "$RC" = "1" ] && grep -qE "error\(cli\):" "$TD/p1b.log" \
  && echo "PHASE1B_PASS" || { echo "PHASE1B_FAIL"; FAIL=1; }

echo "================ phase 2: REAL Tor kill"
if ! tor_alive; then echo "Tor not alive before phase 2 (starting)"; cmd.exe /c 'C:\Users\User\tools\tor-bundle\start-tor.cmd' >/dev/null 2>&1; sleep 20; fi
if kill_tor; then echo "tor confirmed down"; else echo "tor SURVIVED kill attempts"; FAIL=1; fi

echo "== 2a. leecher, real SOCKS port dead -> expect rc=1 structured"
timeout 30 "$CARL" download "$E2E/fixture.torrent" --output-dir "$TD/p2" \
  --proxy "$TOR_SOCKS" --peer "$ONION:18901" > "$TD/p2a.log" 2>&1
RC=$?
echo "rc=$RC"; cat "$TD/p2a.log"
[ "$RC" = "1" ] && grep -q "failing closed" "$TD/p2a.log" \
  && echo "PHASE2A_PASS" || { echo "PHASE2A_FAIL"; FAIL=1; }

echo "== 2b. seeder, real control port dead -> expect rc=1 structured"
timeout 30 "$CARL" seed "$E2E/fixture.torrent" "$TD" --port 18912 \
  --tor-seed --tor-control "$TOR_CONTROL" --tor-socks "$TOR_SOCKS" \
  > "$TD/p2b.log" 2>&1
RC=$?
echo "rc=$RC"; cat "$TD/p2b.log"
[ "$RC" = "1" ] && grep -qE "error\(cli\):" "$TD/p2b.log" \
  && echo "PHASE2B_PASS" || { echo "PHASE2B_FAIL"; FAIL=1; }

echo "================ phase 3: mid-run Tor death"
echo "restart tor first"
cmd.exe /c 'C:\Users\User\tools\tor-bundle\start-tor.cmd' >/dev/null 2>&1
for i in $(seq 1 12); do tor_alive && break; sleep 5; done
tor_alive || { echo "PHASE3_SKIP: tor would not restart"; exit 1; }
echo "== 3a. leecher, dead onion peer + LIVE tor -> must NOT exit (keeps retrying)"
rm -rf "$TD/p3"; mkdir -p "$TD/p3"
timeout 200 "$CARL" download "$E2E/fixture.torrent" --output-dir "$TD/p3" \
  --proxy "$TOR_SOCKS" --peer "$ONION:18901" > "$TD/p3a.log" 2>&1 &
P3_PID=$!
sleep 55   # cross at least one 45s rediscovery tick: route alive => no exit
if alive "$P3_PID"; then echo "PHASE3A_PASS (still retrying, route alive)"; else
  wait "$P3_PID"; RC=$?
  if [ "$RC" = "124" ]; then echo "PHASE3A_FAIL? timeout rc=124 means it WAS killed by timeout, not guard"; FAIL=1
  else echo "PHASE3A_FAIL: exited early rc=$RC"; cat "$TD/p3a.log"; FAIL=1; fi
fi
if alive "$P3_PID"; then
  echo "== 3b. kill tor under the running leecher -> guard must fail closed"
  kill_tor || echo "WARN: tor survived kill in 3b"
  T0=$(date +%s)
  wait "$P3_PID"; RC=$?   # direct wait: zombie-safe (kill -0 answers to zombies)
  T1=$(date +%s)
  echo "leecher exited rc=$RC after $((T1-T0)) s"
  tail -5 "$TD/p3a.log"
  [ "$RC" = "1" ] && grep -q "mid-run" "$TD/p3a.log" \
    && echo "PHASE3B_PASS" || { echo "PHASE3B_FAIL"; FAIL=1; }
fi

echo "================ phase 4: restart tor + positive control"
cmd.exe /c 'C:\Users\User\tools\tor-bundle\start-tor.cmd' >/dev/null 2>&1
for i in $(seq 1 12); do tor_alive && break; sleep 5; done
if tor_alive; then echo "tor back up"; else echo "PHASE4_FAIL: tor did not restart"; FAIL=1; fi
if [ "$FAIL" = "0" ]; then
  echo "== positive control: full seed->leech E2E (seedleech_e2e.sh)"
  if bash /root/seedleech_e2e.sh > "$TD/positive.log" 2>&1; then
    tail -3 "$TD/positive.log"; echo "PHASE4_PASS"
  else
    echo "PHASE4_FAIL: seedleech_e2e failed"; tail -15 "$TD/positive.log"; FAIL=1
  fi
fi

[ "$FAIL" = "0" ] && echo "TORDOWN_ALL_PASS" || echo "TORDOWN_FAIL"
exit $FAIL
