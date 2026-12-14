#!/usr/bin/env bash
# request_e2e.sh — hermetic E2E for the request/quote/caps/status/receipt/cancel/grant pipeline.
# No network. Exercises carl CLI sign/show + fail-closed validation paths.
set -u
CARL="${CARL:-/root/carl-fleet/zig-out/bin/carl}"
D="$(mktemp -d /tmp/req-e2e.XXXXXX)"
GOODC=0; FAIL=0
ck() { # ck <name> <expected_rc> <cmd...>
  local name="$1"; shift
  local want="$1"; shift
  "$@" >"$D/$name.out" 2>"$D/$name.err"
  local rc=$?
  if [ "$rc" = "$want" ]; then GOODC=$((GOODC+1)); echo "GOODC $name (rc=$rc)";
  else FAIL=$((FAIL+1)); echo "FAIL $name: want rc=$want got rc=$rc"; sed 's/^/  out| /' "$D/$name.out" | head -5; sed 's/^/  err| /' "$D/$name.err" | head -5; fi
}
ckg() { # ck with grep assertion: ck <name> <expect_rc> <grep-pattern> <cmd...>
  local name="$1"; shift
  local want="$1"; shift
  local pat="$1"; shift
  "$@" >"$D/$name.out" 2>"$D/$name.err"
  local rc=$?
  if [ "$rc" = "$want" ] && grep -q "$pat" "$D/$name.out"; then GOODC=$((GOODC+1)); echo "GOODC $name (rc=$rc, matched '$pat')";
  else FAIL=$((FAIL+1)); echo "FAIL $name: want rc=$want pat='$pat' got rc=$rc"; sed 's/^/  out| /' "$D/$name.out" | head -6; sed 's/^/  err| /' "$D/$name.err" | head -6; fi
}

# --- fixtures ----------------------------------------------------------------
CLI_SK="1111111111111111111111111111111111111111111111111111111111111111"
WORKER_SK="2222222222222222222222222222222222222222222222222222222222222222"
WORKER_SK_BAD="3333333333333333333333333333333333333333333333333333333333333333"
VERIFIER_SK="4444444444444444444444444444444444444444444444444444444444444444"
# secp256k1 x-only pubkey via python ecdsa not guaranteed; instead compute with carl? Use openssl? Simplest: hardcode known pairs.
python3 - "$D" <<'EOF'
import sys, hashlib, os
# minimal secp256k1 x-only pk derivation using pure python
P=0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
Gx=0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
Gy=0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8
def pt_add(p,q):
    if p is None: return q
    if q is None: return p
    (x1,y1),(x2,y2)=p,q
    if x1==x2 and (y1+y2)%P==0: return None
    if p==q: lam=(3*x1*x1*pow(2*y1,P-2,P))%P
    else: lam=(y2-y1)*pow(x2-x1,P-2,P)%P
    x3=(lam*lam-x1-x2)%P; y3=(lam*(x1-x3)-y1)%P
    return (x3,y3)
def mul(k,p):
    r=None
    while k:
        if k&1: r=pt_add(r,p)
        p=pt_add(p,p); k>>=1
    return r
for name,sk in [("client","1111111111111111111111111111111111111111111111111111111111111111"),
                ("worker","2222222222222222222222222222222222222222222222222222222222222222"),
                ("verifier","4444444444444444444444444444444444444444444444444444444444444444")]:
    k=int(sk,16); pk=mul(k,(Gx,Gy))
    open(os.path.join(sys.argv[1],name+"_pk.hex"),"w").write("%064x"%pk[0])
EOF
CLIENT_PK=$(cat "$D/client_pk.hex")
WORKER_PK=$(cat "$D/worker_pk.hex")
VERIFIER_PK=$(cat "$D/verifier_pk.hex")
SALT="abababababababababababababababababababababababababababababababab"
MODEL_DIGEST="cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
RUN_PROFILE="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
DEADLINE=$(( $(date +%s) + 7200 ))
ONION="$(printf 'a%.0s' $(seq 56)).onion"   # valid 56-char v3 onion
OUTPUT_DIGEST="9999999999999999999999999999999999999999999999999999999999999999"

echo "== 1. request-sign: happy path =="
ckg request_sign 0 "request_id:" \
  "$CARL" request-sign --message "hello world" --salt "$SALT" \
    --worker-key "$WORKER_PK" --model-digest "$MODEL_DIGEST" --run-profile-id "$RUN_PROFILE" \
    --deadline-at "$DEADLINE" --verification-profile standard \
    --temperature 0.7 --max-tokens 512 --stream \
    --sk "$CLI_SK" --out "$D/request.btr"
REQ_ID=$(grep '^request_id:' "$D/request_sign.out" | awk '{print $2}')
BODY_DIGEST=$(grep '^body_digest:' "$D/request_sign.out" | awk '{print $2}')
PC=$(grep '^prompt_commitment:' "$D/request_sign.out" | sed 's/^prompt_commitment://')
[ -n "$REQ_ID" ] && [ -n "$PC" ] && [ ${#PC} -eq 64 ] && { GOODC=$((GOODC+1)); echo "GOODC request_sign ids (request_id+commitment printed, salted commitment is 64-hex)"; } || { FAIL=$((FAIL+1)); echo "FAIL request_sign ids"; }

echo "== 2. request-show: signature verifies =="
ckg request_show 0 "valid:    yes" "$CARL" request-show "$D/request.btr"

echo "== 3. request-sign: zero salt rejected (fail-closed) =="
ck request_zero_salt 1 "$CARL" request-sign --message x --salt "$(printf '0%.0s' $(seq 64))" \
  --worker-key "$WORKER_PK" --model-digest "$MODEL_DIGEST" --run-profile-id "$RUN_PROFILE" \
  --deadline-at "$DEADLINE" --sk "$CLI_SK" --out "$D/bad.btr"

echo "== 4. quote-sign: worker signs bound quote =="
ckg quote_sign 0 "job_id:" \
  "$CARL" quote-sign --request "$D/request.btr" --price 1000 --currency usd \
    --payout 1WorkerAddr --expires-at $(( $(date +%s) + 3600 )) \
    --sk "$WORKER_SK" --out "$D/quote.btr"
JOB_ID=$(grep '^job_id:' "$D/quote_sign.out" | awk '{print $2}')
ckg quote_show 0 "valid:    yes" "$CARL" request-show "$D/quote.btr"

echo "== 5. quote-sign: WRONG worker key rejected (binds request worker_key) =="
ck quote_wrong_worker 1 "$CARL" quote-sign --request "$D/request.btr" --price 1000 \
  --sk "$WORKER_SK_BAD" --out "$D/bad_quote.btr"

echo "== 6. caps-sign: worker capability discovery =="
ckg caps_sign 0 "caps.btr" \
  "$CARL" caps-sign --endpoint "$ONION" --run-profile-id "$RUN_PROFILE" --model-digest "$MODEL_DIGEST" \
    --tool web_search --tool code_exec --context-limit 131072 --concurrency 4 \
    --expires-in-days 7 --sk "$WORKER_SK" --out "$D/caps.btr"
ckg caps_show 0 "valid:    yes" "$CARL" request-show "$D/caps.btr"
ckg caps_tools 0 "tools:      2" "$CARL" request-show "$D/caps.btr"

echo "== 7. job-status-sign: explicit terminal states only =="
ckg status_queued 0 "state=queued" \
  "$CARL" job-status-sign --job-id "$JOB_ID" --state queued --sk "$WORKER_SK" --out "$D/s1.btr"
ckg status_running 0 "state=running" \
  "$CARL" job-status-sign --job-id "$JOB_ID" --state running --progress 50 --sk "$WORKER_SK" --out "$D/s2.btr"
ckg status_completed 0 "state=completed" \
  "$CARL" job-status-sign --job-id "$JOB_ID" --state completed --progress 100 --detail "output_digest=$OUTPUT_DIGEST" \
    --sk "$WORKER_SK" --out "$D/s3.btr"
ckg status_show 0 "valid:    yes" "$CARL" request-show "$D/s3.btr"

echo "== 8. BLANK STREAM is never completed (fail-closed) =="
ck status_blank_stream 1 "$CARL" job-status-sign --job-id "$JOB_ID" --state completed --progress 100 --detail "" \
  --sk "$WORKER_SK" --out "$D/s4.btr"
ck status_blank_stream2 1 "$CARL" job-status-sign --job-id "$JOB_ID" --state completed --progress 0 --detail "x" \
  --sk "$WORKER_SK" --out "$D/s5.btr"
ck status_bogus_state 1 "$CARL" job-status-sign --job-id "$JOB_ID" --state "half-done" --sk "$WORKER_SK" --out "$D/s6.btr"
ck status_zero_job 1 "$CARL" job-status-sign --job-id "$(printf '0%.0s' $(seq 64))" --state queued --sk "$WORKER_SK" --out "$D/s7.btr"

echo "== 8b. explicit terminal states: truncated / tool_failure / failed (detail mandatory; truncated must be <100%) =="
ckg status_truncated 0 "state=truncated" \
  "$CARL" job-status-sign --job-id "$JOB_ID" --state truncated --progress 42 --detail "stream ended early" \
    --sk "$WORKER_SK" --out "$D/s8.btr"
ckg status_truncated_show 0 "valid:    yes" "$CARL" request-show "$D/s8.btr"
ckg status_tool_failure 0 "state=tool_failure" \
  "$CARL" job-status-sign --job-id "$JOB_ID" --state tool_failure --progress 60 --detail "tool=web_search error=timeout" \
    --sk "$WORKER_SK" --out "$D/s9.btr"
ckg status_failed 0 "state=failed" \
  "$CARL" job-status-sign --job-id "$JOB_ID" --state failed --detail "connection reset by peer" \
    --sk "$WORKER_SK" --out "$D/s10.btr"
ck status_truncated_blank 1 "$CARL" job-status-sign --job-id "$JOB_ID" --state truncated --progress 42 --detail "" \
  --sk "$WORKER_SK" --out "$D/s11.btr"
ck status_truncated_100 1 "$CARL" job-status-sign --job-id "$JOB_ID" --state truncated --progress 100 --detail "x" \
  --sk "$WORKER_SK" --out "$D/s12.btr"
ck status_tool_failure_blank 1 "$CARL" job-status-sign --job-id "$JOB_ID" --state tool_failure --detail "" \
  --sk "$WORKER_SK" --out "$D/s13.btr"
ck status_failed_blank 1 "$CARL" job-status-sign --job-id "$JOB_ID" --state failed --detail "" \
  --sk "$WORKER_SK" --out "$D/s14.btr"
ck status_cancelled_blank 1 "$CARL" job-status-sign --job-id "$JOB_ID" --state cancelled --detail "" \
  --sk "$WORKER_SK" --out "$D/s15.btr"

echo "== 9. receipt-sign: zero-byte receipt rejected, real receipt accepted =="
ck receipt_zero_len 1 "$CARL" receipt-sign --job-id "$JOB_ID" --output-digest "$OUTPUT_DIGEST" --output-length 0 \
  --sk "$WORKER_SK" --out "$D/r1.btr"
ck receipt_zero_digest 1 "$CARL" receipt-sign --job-id "$JOB_ID" --output-digest "$(printf '0%.0s' $(seq 64))" --output-length 10 \
  --sk "$WORKER_SK" --out "$D/r2.btr"
ckg receipt_ok 0 "receipt.btr" \
  "$CARL" receipt-sign --job-id "$JOB_ID" --output-digest "$OUTPUT_DIGEST" --output-length 4096 \
    --sk "$WORKER_SK" --out "$D/receipt.btr"
ckg receipt_show 0 "valid:    yes" "$CARL" request-show "$D/receipt.btr"

echo "== 10. cancel-sign: explicit terminal state, reason required =="
ckg cancel_ok 0 "cancel.btr" \
  "$CARL" cancel-sign --job-id "$JOB_ID" --request-key "$CLIENT_PK" --reason user --sk "$CLI_SK" --out "$D/cancel.btr"
ckg cancel_show 0 "reason:      user" "$CARL" request-show "$D/cancel.btr"
ck cancel_bogus_reason 1 "$CARL" cancel-sign --job-id "$JOB_ID" --request-key "$CLIENT_PK" --reason because \
  --sk "$CLI_SK" --out "$D/cancel2.btr"

echo "== 11. grant-sign: verifier authorization record =="
ckg grant_ok 0 "grant.btr" \
  "$CARL" grant-sign --job-id "$JOB_ID" --salt "$SALT" --body-digest "$BODY_DIGEST" \
    --verifier-key "$VERIFIER_PK" --expires-in-days 30 --sk "$CLI_SK" --out "$D/grant.btr"
ckg grant_show 0 "valid:    yes" "$CARL" request-show "$D/grant.btr"
ck grant_zero_salt 1 "$CARL" grant-sign --job-id "$JOB_ID" --salt "$(printf '0%.0s' $(seq 64))" --body-digest "$BODY_DIGEST" \
  --verifier-key "$VERIFIER_PK" --sk "$CLI_SK" --out "$D/grant2.btr"

echo "== 12. tampered record fails verification =="
python3 - "$D" <<'PYEOF'
import sys, os
D=sys.argv[1]
data=bytearray(open(os.path.join(D,'request.btr'),'rb').read())
key=b'9:signature64:'
i=data.find(key)
assert i>=0, 'signature key not found'
i+=len(key)   # raw 64-byte signature payload starts here
data[i]^=0xff   # flip a signature byte (structure intact, sig now wrong)
open(os.path.join(D,'request_tampered.btr'),'wb').write(bytes(data))
PYEOF
ckg tamper_rejected 1 "valid:    no" "$CARL" request-show "$D/request_tampered.btr"

echo "== 13. wrong-domain file rejected =="
echo "not bencode at all" > "$D/junk.btr"
ck junk_rejected 1 "$CARL" request-show "$D/junk.btr"

echo
echo "RESULTS: $GOODC passed, $FAIL failed (dir $D)"
[ "$FAIL" = 0 ] && echo REQUEST_E2E_PASS || echo REQUEST_E2E_FAIL
exit "$FAIL"
