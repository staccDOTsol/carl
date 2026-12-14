#!/usr/bin/env bash
# p4i_e2e.sh — Pay4VerifiableInference commit/reveal interop E2E
# (BUILDLOG Stage 3 line 47).
#
# Roles, each a separate process:
#   worker A = the Zig `carl` binary (p4i-commit-sign / p4i-reveal-sign)
#   worker B = scripts/p4i_ref.py (pure-python BIP-340, no shared code)
#   verifier = Zig `carl` (p4i-round / p4i-round-verify / p4i-verify),
#              cross-checked by python (verify-envelope / verify-receipt)
#
# Proven: cross-impl signature agreement both directions, verifier-minted
# signed round receipts, python-recomputed receipt hashes, mismatch detection
# (commitment_mismatch -> badge: none, rc3), cross-worker splice fail-closed
# (rc1), tampered-signature rejection (rc1 both verifiers), badge gate.
set -u
cd "$(dirname "$0")/.." || exit 1
BIN="${BIN:-/root/carl-fleet/zig-out/bin/carl}"
REF="scripts/p4i_ref.py"
WORK="$(mktemp -d /root/p4i-e2e.XXXXXX)"
GOODC=0
FAIL=0

ok() { echo "ok: $1"; GOODC=$((GOODC+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

# chk <desc> <expected-rc> <cmd...> — run, capture to last.log, compare rc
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

# grepped <desc> <pattern> — assert pattern present in last.log
grepped() {
  if grep -q "$2" "$WORK/last.log"; then ok "$1"; else bad "$1 (missing: $2)"; tail -5 "$WORK/last.log"; fi
}

# keys and material (p4i.zig vector keys; independent E2E job ids)
SK_A="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
SK_B="4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
ENTA="0101010101010101010101010101010101010101010101010101010101010101"
ENTB="0909090909090909090909090909090909090909090909090909090909090909"
JOB_A="carl-p4i-e2e-job-a-0001"
JOB_B="carl-p4i-e2e-job-b-0002"

# output digests + logprob roots via the python reference (independent impl)
eval "$(python3 - "$JOB_A" "$JOB_B" "$ENTA" "$ENTB" <<'PYEOF'
import sys, hashlib
g = {'__name__': 'ref'}
exec(open('scripts/p4i_ref.py').read(), g)
jid_a, jid_b, enta, entb = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]), bytes.fromhex(sys.argv[4])
out_a = hashlib.sha256(b'carl p4i e2e output A').hexdigest()
out_b = hashlib.sha256(b'carl p4i e2e output B').hexdigest()
lp_a = g['compute_logprob_root']([-5, 0, 7]).hex()
lp_b = g['compute_logprob_root']([11, 22, 33]).hex()
pk_b = g['xonly_pubkey'](bytes.fromhex('4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60'))
salt_b = g['derive_salt'](jid_b, pk_b, entb)
cm_b = g['compute_commitment'](jid_b, pk_b, salt_b, bytes.fromhex(out_b), bytes.fromhex(lp_b))
print(f"OUT_A={out_a}; OUT_B={out_b}; LP_A={lp_a}; LP_B={lp_b}")
print(f"PK_B={pk_b.hex()}; SALT_B={salt_b.hex()}; CM_B={cm_b.hex()}")
PYEOF
)"

# ---------------------------------------------------------------- phase 0
chk "python selftest (official BIP-340 vectors)" 0 python3 "$REF" selftest

# ---------------------------------------------------------------- phase 1: worker A (zig) signs, both verifiers check
chk "worker A: zig commit-sign" 0 "$BIN" p4i-commit-sign --sk "$SK_A" --job-id "$JOB_A" --output-sha256 "$OUT_A" --logprob-root "$LP_A" --bond 100000 --height 850000 --entropy "$ENTA" --out "$WORK/a-commit.json"
chk "worker A: zig reveal-sign" 0 "$BIN" p4i-reveal-sign --sk "$SK_A" --commit-in "$WORK/a-commit.json" --output-sha256 "$OUT_A" --logprob-root "$LP_A" --height 850010 --out "$WORK/a-reveal.json"
chk "verifier: python verifies A commit" 0 python3 "$REF" verify-envelope "$WORK/a-commit.json"
chk "verifier: python verifies A reveal" 0 python3 "$REF" verify-envelope "$WORK/a-reveal.json"
chk "verifier: zig verifies A commit" 0 "$BIN" p4i-verify --in "$WORK/a-commit.json"
chk "verifier: zig verifies A reveal" 0 "$BIN" p4i-verify --in "$WORK/a-reveal.json"

# ---------------------------------------------------------------- phase 2: worker B (python) signs, both verifiers check
chk "worker B: python commit-sign" 0 python3 "$REF" make-envelope --op commit --job-id "$JOB_B" --sk "$SK_B" --pubkey "$PK_B" --commitment "$CM_B" --bond 250000 --height 850001 --out "$WORK/b-commit.json"
chk "worker B: python reveal-sign" 0 python3 "$REF" make-envelope --op reveal --job-id "$JOB_B" --sk "$SK_B" --pubkey "$PK_B" --salt "$SALT_B" --output-sha256 "$OUT_B" --logprob-root "$LP_B" --height 850011 --out "$WORK/b-reveal.json"
chk "verifier: zig verifies B commit (cross-impl)" 0 "$BIN" p4i-verify --in "$WORK/b-commit.json"
chk "verifier: zig verifies B reveal (cross-impl)" 0 "$BIN" p4i-verify --in "$WORK/b-reveal.json"
chk "verifier: python verifies B commit" 0 python3 "$REF" verify-envelope "$WORK/b-commit.json"

# ---------------------------------------------------------------- phase 3: verifier mints signed round receipts
chk "verifier: mint round A" 0 "$BIN" p4i-round --commit-in "$WORK/a-commit.json" --reveal-in "$WORK/a-reveal.json" --model ds41-e2e --output-length 26 --logprob-count 3 --out "$WORK/a-round.json"
grepped "round A verdict matched" "verdict: matched"
grepped "round A badge earned" "badge: earned"
chk "verifier: mint round B" 0 "$BIN" p4i-round --commit-in "$WORK/b-commit.json" --reveal-in "$WORK/b-reveal.json" --model qwen4-e2e --output-length 26 --logprob-count 3 --out "$WORK/b-round.json"
grepped "round B verdict matched" "verdict: matched"
grepped "round B badge earned" "badge: earned"
chk "python verify-receipt A (cross-impl hash)" 0 python3 "$REF" verify-receipt "$WORK/a-round.json"
chk "python verify-receipt B (cross-impl hash)" 0 python3 "$REF" verify-receipt "$WORK/b-round.json"
chk "zig round-verify A" 0 "$BIN" p4i-round-verify --in "$WORK/a-round.json"
chk "zig round-verify B" 0 "$BIN" p4i-round-verify --in "$WORK/b-round.json"

# ---------------------------------------------------------------- phase 4: mismatch — same worker+job, reveal material != commitment
OUT_A2="$(python3 -c "import hashlib; print(hashlib.sha256(b'a DIFFERENT output').hexdigest())")"
chk "worker A: reveal-sign over different output" 0 "$BIN" p4i-reveal-sign --sk "$SK_A" --commit-in "$WORK/a-commit.json" --output-sha256 "$OUT_A2" --logprob-root "$LP_A" --height 850012 --out "$WORK/a-reveal-bad.json"
chk "verifier: mismatched round rejected" 3 "$BIN" p4i-round --commit-in "$WORK/a-commit.json" --reveal-in "$WORK/a-reveal-bad.json" --model ds41-e2e --output-length 26 --logprob-count 3 --out "$WORK/bad-round.json"
grepped "mismatch verdict = commitment_mismatch" "verdict: commitment_mismatch"
grepped "mismatch earns NO badge" "badge: none"
chk "zig round-verify mismatched record" 3 "$BIN" p4i-round-verify --in "$WORK/bad-round.json"
# the mismatched record's receipt hash is still internally consistent (the
# verdict itself is what the receipt signs) — only the badge gate fails it
chk "python verify-receipt on mismatched record" 0 python3 "$REF" verify-receipt "$WORK/bad-round.json"

# ---------------------------------------------------------------- phase 5: cross-worker splice fails closed
chk "verifier: cross-worker splice rejected (job mismatch)" 1 "$BIN" p4i-round --commit-in "$WORK/a-commit.json" --reveal-in "$WORK/b-reveal.json" --model ds41-e2e --output-length 26 --logprob-count 3 --out "$WORK/splice-round.json"
mkdir -p /root/p4i-e2e-splice
python3 - "$JOB_A" "$SK_B" "$OUT_A" "$LP_A" "$ENTB" <<'PYEOF'
import sys, json
g = {'__name__': 'ref'}
exec(open('scripts/p4i_ref.py').read(), g)
jid, sk, out, lp, ent = sys.argv[1], bytes.fromhex(sys.argv[2]), sys.argv[3], sys.argv[4], bytes.fromhex(sys.argv[5])
salt = g['derive_salt'](jid, g['xonly_pubkey'](sk), ent)
body = g['reveal_body'](jid, g['xonly_pubkey'](sk).hex(), salt.hex(), out, lp, 850013)
msg = g['reveal_signing_msg'](body)
env = dict(body)
env['signature'] = g['sign_schnorr'](sk, msg).hex()
open('/root/p4i-e2e-splice/b-reveal-a.json', 'w').write(json.dumps(env, indent=1))
PYEOF
chk "verifier: same-job cross-key reveal rejected" 1 "$BIN" p4i-round --commit-in "$WORK/a-commit.json" --reveal-in "/root/p4i-e2e-splice/b-reveal-a.json" --model ds41-e2e --output-length 26 --logprob-count 3 --out "$WORK/splice2-round.json"

# ---------------------------------------------------------------- phase 6: tampered signature rejected by BOTH verifiers
python3 - "$WORK/a-commit.json" "$WORK/a-commit-tampered.json" <<'PYEOF'
import sys, json
env = json.load(open(sys.argv[1]))
sig = bytearray(bytes.fromhex(env['signature']))
sig[0] ^= 0xFF
env['signature'] = sig.hex()
open(sys.argv[2], 'w').write(json.dumps(env, indent=1))
PYEOF
chk "python verify-envelope: tampered commit" 1 python3 "$REF" verify-envelope "$WORK/a-commit-tampered.json"
chk "zig p4i-verify: tampered commit" 1 "$BIN" p4i-verify --in "$WORK/a-commit-tampered.json"
grepped "zig reports bad_signature" "bad_signature"

# ---------------------------------------------------------------- phase 7: malformed inputs fail closed
chk "zig rejects bad sk" 1 "$BIN" p4i-commit-sign --sk "zz" --job-id "$JOB_A" --output-sha256 "$OUT_A" --logprob-root "$LP_A" --out "$WORK/never.json"
chk "zig rejects missing commitment inputs" 1 "$BIN" p4i-commit-sign --sk "$SK_A" --job-id "$JOB_A" --out "$WORK/never2.json"
chk "zig rejects wrong worker key at reveal" 1 "$BIN" p4i-reveal-sign --sk "$SK_B" --commit-in "$WORK/a-commit.json" --output-sha256 "$OUT_A" --logprob-root "$LP_A" --out "$WORK/never3.json"

# ---------------------------------------------------------------- report
echo "p4i E2E: $GOODC ok, $FAIL fail (workdir $WORK)"
if [ "$FAIL" = 0 ]; then
  echo P4I_E2E_PASS
  rm -rf "$WORK" /root/p4i-e2e-splice
  exit 0
fi
echo P4I_E2E_FAIL
exit 1
