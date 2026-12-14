#!/usr/bin/env bash
# tf_lane_check.sh — probe local TensorFold inference lanes (Stage 3 line 49).
#
# Queries each lane's OpenAI-compatible endpoint, reports the model actually
# served, and measures a tiny real completion (first-token wall time + decode
# tok/s from the server's usage block). Output = one JSON line per lane plus
# a final summary. Exit 0 if at least one lane answers, 1 if all are down.
#
# Lanes are defined by C:\tf-rocm\lane-switch.ps1 / lane-watchdog.ps1 on this
# box; which model sits on which port changes over time, so this script
# REPORTS what is served instead of assuming (support matrix = tests, not
# promises).
#
# Usage: bash scripts/tf_lane_check.sh [port ...]   (default: 8008 8009)
set -u
PORTS="${@:-8008 8009}"
PY="${PYTHON:-python}"
UP=0
DOWN=0
RESULTS=""

for P in $PORTS; do
  MODELS_JSON="$(curl -s -m 5 "http://127.0.0.1:$P/v1/models" 2>/dev/null || true)"
  if [ -z "$MODELS_JSON" ]; then
    RESULTS="$RESULTS{\"lane\":\"127.0.0.1:$P\",\"status\":\"down\"}\n"
    DOWN=$((DOWN+1))
    continue
  fi
  MODEL_ID="$("$PY" -c "import json,sys; d=json.loads(sys.argv[1]); print(d['data'][0]['id'] if d.get('data') else '')" "$MODELS_JSON" 2>/dev/null || true)"
  if [ -z "$MODEL_ID" ]; then
    RESULTS="$RESULTS{\"lane\":\"127.0.0.1:$P\",\"status\":\"up\",\"model\":\"\",\"error\":\"no models listed\"}\n"
    UP=$((UP+1))
    continue
  fi
  CTX="$("$PY" -c "import json,sys; d=json.loads(sys.argv[1]); m=d['data'][0]; print(m.get('context_length') or m.get('max_model_len') or 0)" "$MODELS_JSON" 2>/dev/null || echo 0)"
  BODY="{\"model\":\"$MODEL_ID\",\"messages\":[{\"role\":\"user\",\"content\":\"Reply with exactly: OK\"}],\"max_tokens\":16,\"stream\":false,\"temperature\":0}"
  T0=$(date +%s%N 2>/dev/null || echo 0)
  RESP="$(curl -s -m 120 -X POST "http://127.0.0.1:$P/v1/chat/completions" -H 'Content-Type: application/json' -d "$BODY" 2>/dev/null || true)"
  T1=$(date +%s%N 2>/dev/null || echo 0)
  ELAPSED_MS=$(( (T1 - T0) / 1000000 ))
  "$PY" - "$P" "$MODEL_ID" "$CTX" "$ELAPSED_MS" "$RESP" <<'PYEOF'
import json, sys
port, model, ctx, elapsed_ms, resp = sys.argv[1:6]
out = {"lane": "127.0.0.1:" + port, "status": "up", "model": model, "context_length": int(ctx or 0), "elapsed_ms": int(elapsed_ms)}
try:
    d = json.loads(resp)
    ch = (d.get("choices") or [{}])[0]
    out["finish_reason"] = ch.get("finish_reason")
    out["completion"] = ((ch.get("message") or {}).get("content") or "").strip()[:40]
    u = d.get("usage") or {}
    ct = u.get("completion_tokens") or 0
    out["completion_tokens"] = ct
    if ct and int(elapsed_ms) > 0:
        out["tok_s"] = round(ct / (int(elapsed_ms) / 1000.0), 2)
except Exception as e:
    out["status"] = "error"
    out["error"] = str(e)[:120]
    out["raw_head"] = (resp or "")[:120]
print(json.dumps(out))
PYEOF
  UP=$((UP+1))
done

printf "%b" "$RESULTS"
echo "== tf_lane_summary up=$UP down=$DOWN"
if [ "$UP" -eq 0 ]; then
  echo "TF_LANE_ALL_DOWN"
  exit 1
fi
echo "TF_LANE_CHECK_OK"
