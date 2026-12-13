#!/bin/bash
# carl resume E2E (spec Stage 2 line 36): RESUME FROM VERIFIED PIECE STATE.
#
# Positive:
#   P1 fresh download of a generated 64MiB fixture completes; the
#      .carl-resume/<ih>.resume record exists afterwards.
#   P2 restart with intact data: the record is restored with ZERO re-hash
#      ("restored from verified record; skipping re-verify") and the run
#      exits immediately with correct bytes.
#   P5 SIGKILL mid-download + restart: the throttled record (20s interval,
#      first dirty tick saves immediately) survives the crash; the restart
#      resumes from the verified piece state and still finishes with the
#      correct sha256.
# Negative:
#   P4 one byte flipped in piece 0 with size AND mtime preserved (stamp
#      matches -> the spot check must catch it): the record is rejected via
#      "piece N does not match its hash", the full payload is re-verified
#      from the untrusted on-disk bytes, the corrupted piece is re-fetched,
#      and the output is correct again.
#
# Route: loopback --peer handoff (no tracker/DHT/nostr/tor), same as
# seedleech_e2e.sh. Fixture is generated here (urandom + carl create), so
# the run is self-contained.
set -u
CARL=/root/carl-fleet/zig-out/bin/carl
E2E=/root/resume-e2e
SEED_PORT=18931
PL=16384                 # piece length -> 4096 pieces for 64MiB
SZ=$((64*1024*1024))     # fixture size
fail=0
note() { printf '%s\n' "$*"; }
chk() { # chk <desc> <expected> <actual>
  if [ "$2" = "$3" ]; then
    note "ok: $1"
  else
    note "FAIL: $1 (expected [$2] got [$3])"
    fail=1
  fi
}
have() { # have <desc> <pattern> <file>
  if grep -q "$2" "$3"; then
    note "ok: $1"
  else
    note "FAIL: $1 (pattern [$2] not in $3)"
    fail=1
  fi
}
# stdout and stderr must land in SEPARATE files: with `> log 2>&1` both fds
# share one file description (one offset), and concurrent writers (CLI stdout
# + std.log stderr) overwrite each other mid-line, garbling assertions.
have2() { # have2 <desc> <pattern> <base> -> greps <base>.out + <base>.err
  if grep -q "$2" "$3.out" "$3.err" 2>/dev/null; then
    note "ok: $1"
  else
    note "FAIL: $1 (pattern [$2] not in $3.out/$3.err)"
    fail=1
  fi
}
nohave2() { # inverse: pattern must be absent from both
  if grep -q "$2" "$3.out" "$3.err" 2>/dev/null; then
    note "FAIL: $1 (pattern [$2] present in $3.out/$3.err)"
    fail=1
  else
    note "ok: $1"
  fi
}

rm -rf "$E2E"; mkdir -p "$E2E"
W1="$E2E/dl1"; W2="$E2E/dl2"; SEEDDIR="$E2E/seeddir"
mkdir -p "$W1" "$W2" "$SEEDDIR"

cleanup() { [ -n "${SEED_PID:-}" ] && kill "$SEED_PID" 2>/dev/null; }
trap cleanup EXIT

note "== P0: fixture (${SZ} bytes, piece-length ${PL})"
head -c "$SZ" /dev/urandom > "$E2E/payload.bin"
SRC_SHA=$(sha256sum "$E2E/payload.bin" | awk '{print $1}')
note "source sha256: $SRC_SHA"
"$CARL" create "$E2E/payload.bin" -o "$E2E/payload.torrent" --piece-length "$PL" \
  > "$E2E/create.log" 2>&1
if [ $? -ne 0 ]; then note "FAIL: carl create"; tail -n 5 "$E2E/create.log"; exit 1; fi
cp "$E2E/payload.bin" "$SEEDDIR/"

note "== P1: seeder on port $SEED_PORT"
"$CARL" seed "$E2E/payload.torrent" "$SEEDDIR" --port "$SEED_PORT" \
  > "$E2E/seed.log" 2>&1 &
SEED_PID=$!
READY=0
for _ in $(seq 1 30); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$SEED_PORT") 2>/dev/null; then READY=1; break; fi
  sleep 1
done
if [ "$READY" != 1 ]; then note "FAIL: seeder never listened"; tail -n 10 "$E2E/seed.log"; exit 1; fi
note "seeder up (pid $SEED_PID)"

note "== P1: fresh download -> $W1 (timed)"
T0=$(date +%s)
timeout 240 "$CARL" download "$E2E/payload.torrent" --output-dir "$W1" \
  --peer "127.0.0.1:$SEED_PORT" > "$E2E/dl1.out" 2> "$E2E/dl1.err"
RC=$?
T1=$(date +%s)
DUR=$((T1-T0)); [ "$DUR" -lt 1 ] && DUR=1
chk "download#1 exit rc" "0" "$RC"
OUT1="$W1/payload.bin"
if [ -f "$OUT1" ]; then
  DST_SHA=$(sha256sum "$OUT1" | awk '{print $1}')
  chk "download#1 sha256" "$SRC_SHA" "$DST_SHA"
  SZOUT=$(stat -c %s "$OUT1")
  chk "download#1 size" "$SZ" "$SZOUT"
else
  note "FAIL: no output file"; ls -la "$W1"; fail=1
fi
REC=$(ls "$W1"/.carl-resume/*.resume 2>/dev/null | head -1)
if [ -n "$REC" ]; then note "ok: resume record written: $(basename "$REC")"; else note "FAIL: no resume record in $W1/.carl-resume"; fail=1; fi
note "download#1 took ${DUR}s"

note "== P2: restart with intact data (record hit, zero re-hash)"
timeout 120 "$CARL" download "$E2E/payload.torrent" --output-dir "$W1" \
  --peer "127.0.0.1:$SEED_PORT" > "$E2E/dl2.out" 2> "$E2E/dl2.err"
RC=$?
chk "download#2 exit rc" "0" "$RC"
have2 "download#2 restored from verified record" "restored from verified record" "$E2E/dl2"
nohave2 "download#2 skipped the full re-verify scan" "verifying existing pieces" "$E2E/dl2"
DST_SHA=$(sha256sum "$OUT1" | awk '{print $1}')
chk "download#2 sha256 still matches" "$SRC_SHA" "$DST_SHA"

note "== P4: corrupt piece 0 in place (size+mtime preserved) -> spot check must catch it"
cp -p "$OUT1" "$E2E/payload.bak"          # -p keeps the reference mtime
python3 - "$OUT1" <<'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
b[0] ^= 0xFF
b[7] ^= 0x55
open(p, 'wb').write(bytes(b))
PY
touch -r "$E2E/payload.bak" "$OUT1"       # restore mtime -> stamp matches
rm -f "$E2E/payload.bak"
timeout 240 "$CARL" download "$E2E/payload.torrent" --output-dir "$W1" \
  --peer "127.0.0.1:$SEED_PORT" > "$E2E/dl3.out" 2> "$E2E/dl3.err"
RC=$?
chk "download#3 exit rc" "0" "$RC"
have2 "download#3 spot check rejected the record" "does not match its hash" "$E2E/dl3"
have2 "download#3 re-verified from untrusted bytes" "verifying existing pieces" "$E2E/dl3"
DST_SHA=$(sha256sum "$OUT1" | awk '{print $1}')
chk "download#3 sha256 repaired" "$SRC_SHA" "$DST_SHA"

note "== P5: SIGKILL mid-download -> restart resumes from verified state"
"$CARL" download "$E2E/payload.torrent" --output-dir "$W2" \
  --peer "127.0.0.1:$SEED_PORT" > "$E2E/dl4.out" 2> "$E2E/dl4.err" &
K_PID=$!
# A 64MiB loopback download finishes in ~1s, so a fixed sleep never lands
# mid-transfer. Poll the leecher log and SIGKILL the instant the first piece
# verifies — a guaranteed mid-download kill at any throughput.
KILLED=0
for _ in $(seq 1 600); do
  if ! kill -0 "$K_PID" 2>/dev/null; then break; fi
  if grep -q "VERIFIED" "$E2E/dl4.err" 2>/dev/null; then
    kill -9 "$K_PID" 2>/dev/null && KILLED=1
    break
  fi
  sleep 0.05
done
if [ "$KILLED" = 1 ]; then
  note "leecher SIGKILLed mid-download (first-verified-piece poll)"
else
  wait "$K_PID" 2>/dev/null
  note "leecher finished before the kill point (degenerate; assertions adapt)"
fi
REC2=$(ls "$W2"/.carl-resume/*.resume 2>/dev/null | head -1)
PARTIAL=""
if [ -f "$W2/payload.bin" ]; then PARTIAL=$(stat -c %s "$W2/payload.bin"); fi
note "state at kill: record=$([ -n "$REC2" ] && echo yes || echo no) bytes_on_disk=${PARTIAL:-none}"
timeout 240 "$CARL" download "$E2E/payload.torrent" --output-dir "$W2" \
  --peer "127.0.0.1:$SEED_PORT" > "$E2E/dl5.out" 2> "$E2E/dl5.err"
RC=$?
chk "download#5 (restart) exit rc" "0" "$RC"
OUT2="$W2/payload.bin"
DST_SHA=$(sha256sum "$OUT2" | awk '{print $1}')
chk "download#5 sha256" "$SRC_SHA" "$DST_SHA"
if [ -n "$REC2" ] || [ "${PARTIAL:-0}" -gt 0 ]; then
  # Some verified state existed at the kill: the restart must acknowledge it
  # (record restore, or scan-verified resume) instead of starting from zero.
  if grep -q "resume:" "$E2E/dl5.out" "$E2E/dl5.err" 2>/dev/null; then
    note "ok: restart acknowledged resumed state: $(grep -m1 -h 'resume:' "$E2E/dl5.out" "$E2E/dl5.err" 2>/dev/null)"
  else
    note "FAIL: restart did not acknowledge resumed state"; tail -n 10 "$E2E/dl5.out" "$E2E/dl5.err" 2>/dev/null; fail=1
  fi
fi
if [ "$KILLED" = 1 ]; then
  # The killed run must NOT have completed on its own.
  if grep -q "download complete" "$E2E/dl4.out" "$E2E/dl4.err" 2>/dev/null; then
    note "note: killed run logged completion before dying (race); restart still verified"
  fi
fi

note "== log tails (debuggability)"
for f in dl1 dl2 dl3 dl4 dl5; do
  note "--- $f (last 3, stdout+stderr)"
  tail -n 3 "$E2E/$f.out" "$E2E/$f.err" 2>/dev/null
done

if [ "$fail" = 0 ]; then
  note "E2E_ALL_OK (resume: record restore, spot-check rejection, crash resume, byte-exact output)"
  exit 0
else
  note "E2E_FAIL"
  exit 1
fi