#!/bin/bash
# Run carl-fleet tests in WSL against the Windows tree.
#
# Pitfalls encoded here (learned the hard way):
#  - WSL zig lives at /root/tools/zig-x86_64-linux-0.16.0/zig (NOT on default PATH).
#  - Zig 0.16 test runner writes progress to STDERR, not stdout.
#  - `zig build test` under non-interactive wsl.exe can report
#    "failed command: .../test --listen=-" (stdin runner-protocol artifact)
#    even when the binary itself passes; run the cached binary directly.
#  - Full suite needs >120s wall time (SAM-dial backoff tests); use timeout 300.
set -e
wsl.exe -e bash -lc '
  rsync -a /mnt/c/Users/User/carl-fleet/src/ /root/carl-fleet/src/
  cd /root/carl-fleet
  export PATH="/root/tools/zig-x86_64-linux-0.16.0:$PATH"
  zig build test > /root/testrun.log 2>&1 || true
  if grep -q "All [0-9]* tests passed" /root/testrun.log; then
    grep "All [0-9]* tests passed" /root/testrun.log
  else
    BIN=$(grep -o "\./\.zig-cache/o/[a-f0-9]*/test" /root/testrun.log | head -1)
    [ -n "$BIN" ] || BIN=$(ls -td .zig-cache/o/*/test 2>/dev/null | head -1)
    echo "direct-run: $BIN"
    timeout 300 "$BIN" --seed=0x1 2>&1 | tail -3
  fi
'