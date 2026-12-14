#!/usr/bin/env bash
# replay_report_e2e.sh — Stage 3 line 48 E2E (BUILDLOG):
#   "Non-Qwencoin stock model under Qwencoin-enabled verification;
#    publish what matched and why."
#
# Spec §6 badge 4 (replay verified): authorized Qwencoin-enabled peers rerun
# the SAME STOCK checkpoint under Qwencoin-enabled verification and publish
# what matched and why. Flow:
#   worker A   = zig carl (p4i-commit-sign / p4i-reveal-sign), matched round
#   bad reveal = zig carl (commitment_mismatch round)
#   verifier   = zig carl replay-report-mint / replay-report-show
#   trust      = zig carl trust-gen (pins the report signer key)
#   digests    = scripts/p4i_ref.py (independent python reference)
#
# Proven: stock lineage + qwencoin mode publishes a signed report that binds
# the round (both digests covered, reasons printed, badge earned), the
# Qwencoin-enabled gate fails closed for an unpinned verifier key or a
# missing trust record, the mismatched round publishes honestly as
# matched=0/N with badge:none (rc3), fabricated/uncovered/contradictory
# evidence and tampered wires fail closed (rc1), bad tokens rc1.
set -u
cd "$(dirname "$0")/.." || exit 1
BIN="${BIN:-/root/carl-fleet/zig-out/bin/carl}"
REF="scripts/p4i_ref.py"
WORK="$(mktemp -d /root/replay-report-e2e.XXXXXX)"
GOODC=0
FAIL=0

ok() { echo "ok: $1"; GOODC=$((GOODC+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

chk() {
  local desc="$1" want="$2"
  shift 2
  "$@" > "$WORK/last.log" 2>&1
  local rc=$?
  if [ "$rc" = "$want" ]; then
    ok "$desc (rc=$rc)"
  else
    bad "$desc (rc=$rc want=$want)"
    tail -5 "$WORK/last.log"
  fi
}

grepped() {
  if grep -q "$2" "$WORK/last.log"; then ok "$1"; else bad "$1 (missing: $2)"; tail -5 "$WORK/last.log"; fi
}

# keys: worker A (p4i vectors), report signer, trust signer, an unpinned key
SK_A="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
SK_V="232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142"
SK_T="434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162"
SK_W="636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182"
ENTA="0101010101010101010101010101010101010101010101010101010101010101"
JOB_A="carl-replay-report-e2e-job-0001"

# digests via the independent python reference
eval "$(python3 - "$JOB_A" "$ENTA" "$SK_V" "$SK_W" <<'PYEOF'
import sys, hashlib
g = {'__name__': 'ref'}
exec(open('scripts/p4i_ref.py').read(), g)
jid, enta, skv, skw = sys.argv[1], bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), bytes.fromhex(sys.argv[4])
out = hashlib.sha256(b'carl replay-report e2e output').hexdigest()
out2 = hashlib.sha256(b'a DIFFERENT output').hexdigest()
lp = g['compute_logprob_root']([-5, 0, 7]).hex()
vpk = g['xonly_pubkey'](skv).hex()
wpk = g['xonly_pubkey'](bytes.fromhex('0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20')).hex()
wkp = g['xonly_pubkey'](skw).hex()
print(f"OUT={out}; OUT2={out2}; LP={lp}; VPK={vpk}; WPK={wpk}; WKP={wkp}")
PYEOF
)"

# ---------------------------------------------------------------- phase 0
chk "python selftest (official BIP-340 vectors)" 0 python3 "$REF" selftest

# ---------------------------------------------------------------- phase 1: round fixtures
chk "worker A: zig commit-sign" 0 "$BIN" p4i-commit-sign --sk "$SK_A" --job-id "$JOB_A" --output-sha256 "$OUT" --logprob-root "$LP" --bond 100000 --height 850000 --entropy "$ENTA" --out "$WORK/a-commit.json"
chk "worker A: zig reveal-sign (matched material)" 0 "$BIN" p4i-reveal-sign --sk "$SK_A" --commit-in "$WORK/a-commit.json" --output-sha256 "$OUT" --logprob-root "$LP" --height 850010 --out "$WORK/a-reveal.json"
chk "verifier: mint matched round" 0 "$BIN" p4i-round --commit-in "$WORK/a-commit.json" --reveal-in "$WORK/a-reveal.json" --model stock-ds41-e2e --output-length 26 --logprob-count 3 --out "$WORK/a-round.json"
grepped "round verdict matched" "verdict: matched"
chk "worker A: reveal over DIFFERENT output (mismatch fixture)" 0 "$BIN" p4i-reveal-sign --sk "$SK_A" --commit-in "$WORK/a-commit.json" --output-sha256 "$OUT2" --logprob-root "$LP" --height 850012 --out "$WORK/a-reveal-bad.json"
chk "verifier: mint mismatched round" 3 "$BIN" p4i-round --commit-in "$WORK/a-commit.json" --reveal-in "$WORK/a-reveal-bad.json" --model stock-ds41-e2e --output-length 26 --logprob-count 3 --out "$WORK/bad-round.json"
grepped "mismatch verdict" "verdict: commitment_mismatch"

# ---------------------------------------------------------------- phase 2: trust record pinning the report signer
chk "trust-gen: record pinning the report signer" 0 "$BIN" trust-gen --sk "$SK_T" --add-key "$VPK" --epoch 1 --expires-in-days 3650 --out "$WORK/trust.btr"
chk "trust-gen: record WITHOUT the report signer (gate negative)" 0 "$BIN" trust-gen --sk "$SK_T" --add-key "$WKP" --epoch 1 --expires-in-days 3650 --out "$WORK/trust-nopinner.btr"

# ---------------------------------------------------------------- phase 3: stock model under Qwencoin-enabled verification — happy path
EV_OK="$OUT:1:output sha256 equals worker A reveal material recomputed by the verifier;$LP:1:logprob Merkle root equals the recomputed root over pinned quantized logprobs"
chk "mint: stock lineage + standard mode (no trust record needed)" 0 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode standard --contract deterministic-v1 --evidence "$EV_OK" --verifier-sk "$SK_V" --out "$WORK/report-std.json"
grepped "mint prints badge earned" "badge:      earned"
grepped "mint prints lineage stock" "lineage:    stock"
grepped "mint prints mode standard" "mode:       standard"
grepped "mint prints 2/2 matched" "evidence:   2/2 matched"
chk "mint: stock lineage + QWENCoin mode, verifier pinned in trust record" 0 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode qwencoin --contract deterministic-v1 --evidence "$EV_OK" --verifier-sk "$SK_V" --trust-file "$WORK/trust.btr" --out "$WORK/report-qwc.json"
grepped "qwencoin mint badge earned" "badge:      earned"
grepped "qwencoin mint mode qwencoin" "mode:       qwencoin"
chk "show: standard report re-verifies and publishes what matched" 0 "$BIN" replay-report-show --in "$WORK/report-std.json" --round "$WORK/a-round.json"
grepped "show badge earned" "badge:      earned"
grepped "show verdict matched" "verdict:    matched"
grepped "show signature ok" "signature:  ok"
grepped "show publishes output digest as MATCHED with reason" "output_sha256 $OUT MATCHED"
grepped "show publishes logprob digest as MATCHED with reason" "logprob_root $LP MATCHED"
grepped "show prints matched count" "matched:    2/2"
chk "show: qwencoin-mode report re-verifies (gate passes, verifier pinned)" 0 "$BIN" replay-report-show --in "$WORK/report-qwc.json" --round "$WORK/a-round.json" --trust-file "$WORK/trust.btr"
grepped "show qwencoin badge earned" "badge:      earned"
chk "show: report WITHOUT --round still verifies sig, warns on binding" 0 "$BIN" replay-report-show --in "$WORK/report-std.json"
grepped "binding warn present" "binding not re-checked"

# ---------------------------------------------------------------- phase 4: mismatched round publishes honestly (no badge, rc3)
EV_BAD="$OUT2:0:reveal output sha256 does not open to the commit commitment (wrong material revealed);$LP:0:logprob root covered but the round verdict is commitment_mismatch"
chk "mint: mismatched round publishes matched=0 honestly" 0 "$BIN" replay-report-mint --round "$WORK/bad-round.json" --lineage stock --mode standard --contract deterministic-v1 --evidence "$EV_BAD" --verifier-sk "$SK_V" --out "$WORK/report-bad.json"
chk "show: mismatched report rc3 badge none (fail-closed, honest publish)" 3 "$BIN" replay-report-show --in "$WORK/report-bad.json" --round "$WORK/bad-round.json"
grepped "show badge none" "badge:      none"
grepped "show verdict commitment_mismatch" "verdict:    commitment_mismatch"
grepped "show publishes MISMATCH rows" "MISMATCH"
grepped "show prints 0/2 matched" "matched:    0/2"

# ---------------------------------------------------------------- phase 5: fail-closed evidence rules
EV_FAB="$OUT:1:right digest;$(python3 -c "import hashlib;print(hashlib.sha256(b'not in this round').hexdigest())"):1:fabricated digest"
chk "mint: fabricated digest (not a round digest) rc1" 1 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode standard --contract deterministic-v1 --evidence "$EV_FAB" --verifier-sk "$SK_V" --out "$WORK/never.json"
EV_THIN="$OUT:1:only one round digest covered"
chk "mint: single-digest coverage rc1 (both digests must be covered)" 1 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode standard --contract deterministic-v1 --evidence "$EV_THIN" --verifier-sk "$SK_V" --out "$WORK/never2.json"
EV_CONTRA="$OUT:0:matched round but a mismatched item;$LP:1:fine"
chk "mint: matched verdict + mismatched item contradicts rc1" 1 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode standard --contract deterministic-v1 --evidence "$EV_CONTRA" --verifier-sk "$SK_V" --out "$WORK/never3.json"
EV_WRONG="$OUT2:1:digest from the mismatched round, not this one;$LP:1:same root though"
chk "mint: evidence from the OTHER round fails binding rc1" 1 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode standard --contract deterministic-v1 --evidence "$EV_WRONG" --verifier-sk "$SK_V" --out "$WORK/never4.json"

# ---------------------------------------------------------------- phase 6: Qwencoin-enabled gate fails closed
chk "gate: qwencoin mode WITHOUT trust record rc1" 1 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode qwencoin --contract deterministic-v1 --evidence "$EV_OK" --verifier-sk "$SK_V" --out "$WORK/never5.json"
grepped "gate demands trust record" "requires --trust-file"
chk "gate: qwencoin mode with UNPINNED verifier key rc1" 1 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode qwencoin --contract deterministic-v1 --evidence "$EV_OK" --verifier-sk "$SK_W" --trust-file "$WORK/trust.btr" --out "$WORK/never6.json"
grepped "gate reports VerifierNotPinned" "VerifierNotPinned"
chk "gate: standard mode ignores trust file (no gate)" 0 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode standard --contract deterministic-v1 --evidence "$EV_OK" --verifier-sk "$SK_V" --trust-file "$WORK/trust-nopinner.btr" --out "$WORK/report-nogate.json"

# ---------------------------------------------------------------- phase 7: tampered report + bad tokens fail closed
python3 - "$WORK/report-std.json" "$WORK/report-tampered.json" <<'PYEOF'
import sys, json
doc = json.load(open(sys.argv[1]))
w = bytearray(bytes.fromhex(doc['wire_hex']))
w[len(w)//2] ^= 0xFF          # flip a byte mid-wire
doc['wire_hex'] = w.hex()
open(sys.argv[2], 'w').write(json.dumps(doc))
PYEOF
chk "show: tampered wire rc1" 1 "$BIN" replay-report-show --in "$WORK/report-tampered.json" --round "$WORK/a-round.json"
chk "mint: bad lineage token rc1" 1 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage bogus --mode standard --contract deterministic-v1 --evidence "$EV_OK" --verifier-sk "$SK_V" --out "$WORK/never7.json"
chk "mint: bad mode token rc1" 1 "$BIN" replay-report-mint --round "$WORK/a-round.json" --lineage stock --mode bogus --contract deterministic-v1 --evidence "$EV_OK" --verifier-sk "$SK_V" --out "$WORK/never8.json"
chk "mint: missing round file rc1" 1 "$BIN" replay-report-mint --round "$WORK/does-not-exist.json" --lineage stock --mode standard --contract deterministic-v1 --evidence "$EV_OK" --verifier-sk "$SK_V" --out "$WORK/never9.json"

# ---------------------------------------------------------------- report
echo "replay-report E2E: $GOODC ok, $FAIL fail (workdir $WORK)"
if [ "$FAIL" = 0 ]; then
  echo REPLAY_REPORT_E2E_PASS
  rm -rf "$WORK"
  exit 0
fi
echo REPLAY_REPORT_E2E_FAIL
exit 1
