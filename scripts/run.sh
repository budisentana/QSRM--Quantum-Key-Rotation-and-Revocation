#!/usr/bin/env bash
# Run one experiment and record it in results/<exp>/<UTC timestamp>/.
#
#   scripts/run.sh qsrm1            a measurement run
#   QUICK=1 scripts/run.sh qsrm1    small grid, to test the harness
#
# A measurement needs a clean git tree and every CPU fixed at 2.0 GHz (the
# user sets that; this script never uses sudo). The result directory gets a
# VALID marker only if the gates held from start to end and the experiment
# succeeded; otherwise it is marked DEV. Experiments that emulate a network
# run in a container with its own loopback (NET_ADMIN, no other network).
# env: REPS=30 ALLOW_UNFIXED=1 ALLOW_DIRTY=1 RESULTS_DIR=...
set -euo pipefail
EXP=${1:?usage: scripts/run.sh qsrmN}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
QTIM=$ROOT/../qtim
export PATH=$HOME/go-sdk/go/bin:$PATH
source "$QTIM/scripts/lib/measure.sh" # fixed_ok, start_sampler, pkg_temp, throttle, print_pin_help
QUICK=${QUICK:-0} REPS=${REPS:-30} NETEM="qsrm4 qsrm6 qsrm7"
WHY=()

dirty() { git -C "$ROOT" status --porcelain -- . ':!results' | grep -q .; }
if dirty; then
  [[ ${ALLOW_DIRTY:-$QUICK} == 1 ]] || { echo "work tree is not clean; commit first" >&2; exit 2; }
  WHY+=("dirty tree")
fi
if ! fixed_ok; then
  [[ ${ALLOW_UNFIXED:-$QUICK} == 1 ]] || { print_pin_help; exit 2; }
  WHY+=("CPU frequency not fixed")
fi
[[ $QUICK == 1 ]] && WHY+=("quick grid")
(( REPS >= 30 )) || WHY+=("fewer than 30 repetitions")

BIN=$ROOT/bin; mkdir -p "$BIN"
(cd "$ROOT/experiments" && export GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 &&
  go build -o "$BIN/qsrmbench" . && go build -o "$BIN/qsrm-cp" github.com/budisentana/qsrm/cmd/qsrm-cp)
CIRCL=$(cd "$ROOT/experiments" && GOTOOLCHAIN=go1.27.4 go list -m -f '{{.Version}}{{if .Replace}} REPLACED{{end}}' github.com/cloudflare/circl)
[[ $CIRCL != *REPLACED* ]] || { echo "tokens must be verified with upstream CIRCL, found: $CIRCL" >&2; exit 1; }
if [[ $EXP == qsrm2 || $EXP == qsrm2b ]]; then
  (cd "$QTIM" && GOTOOLCHAIN=local && for c in dealer signer issuer keyctl; do go build -o "$BIN/$c" "./cmd/$c"; done)
fi

TS=$(date -u +%Y%m%dT%H%M%SZ)
OUT=${RESULTS_DIR:-$ROOT/results}/$EXP/$TS
mkdir -p "$OUT"
PHASE=$(mktemp); echo run > "$PHASE"
start_sampler "$OUT/temps.csv" "$PHASE"
T0=$(pkg_temp) THR0=$(throttle) START=$(date +%s)
LOAD0=$(cut -d' ' -f1 /proc/loadavg) OTHERS=$(docker ps -q 2>/dev/null | wc -l)
trap 'stop_sampler; rm -f "$PHASE"' EXIT

ARGS=(-exp "$EXP" -reps "$REPS" -bin "$BIN" -out "$OUT"); [[ $QUICK == 1 ]] && ARGS+=(-quick)
STATUS=0
if [[ " $NETEM " == *" $EXP "* ]]; then
  # Root inside the container, for tc only; results are handed back at the end.
  docker run --rm --network none --cap-add NET_ADMIN -v "$BIN:$BIN:ro" -v "$OUT:$OUT" qtim-t3:1 \
    sh -c '"$@"; s=$?; chown -R '"$(id -u):$(id -g)"' '"$OUT"'; exit $s' _ "$BIN/qsrmbench" "${ARGS[@]}" 2>&1 | tee "$OUT/run.log" || STATUS=$?
else
  "$BIN/qsrmbench" "${ARGS[@]}" 2>&1 | tee "$OUT/run.log" || STATUS=$?
fi
stop_sampler
(( STATUS == 0 )) || WHY+=("experiment failed ($STATUS)")
fixed_ok || [[ " ${WHY[*]} " == *"not fixed"* ]] || WHY+=("CPU frequency changed during the run")
THR1=$(throttle); [[ $THR0 == "$THR1" ]] || WHY+=("thermal throttling")

WHY_S=$(IFS=';'; echo "${WHY[*]-}") python3 -I - "$OUT/meta.json" <<PY
import json, os, platform, sys
json.dump({"experiment": "$EXP", "timestamp_utc": "$TS", "status": "dev" if os.environ["WHY_S"] else "valid",
  "not_valid_because": [w for w in os.environ["WHY_S"].split(";") if w], "args": """${ARGS[*]}""",
  "qsrm_commit": "$(git -C "$ROOT" rev-parse HEAD)", "qtim_commit": "$(git -C "$QTIM" rev-parse HEAD)", "qsam_commit": "$(git -C "$ROOT/../qsam" rev-parse HEAD)",
  "go_version": "$(cd "$ROOT/experiments" && GOTOOLCHAIN=go1.27.4 go version)", "circl": "$CIRCL",
  "cpu_model": "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)",
  "cpu_governor": "$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)",
  "cpu_freq_khz_min_max": "$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_min_freq)/$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq)",
  "temp_pkg_c_before": $T0, "temp_pkg_c_after": $(pkg_temp), "throttle_before": "$THR0", "throttle_after": "$THR1",
  "load_before": $LOAD0, "other_containers_running": $OTHERS, "duration_s": $(($(date +%s) - START)),
  "kernel": platform.release(), "network": "container loopback with tc" if "$EXP" in "$NETEM".split() else "host loopback"},
  open(sys.argv[1], "w"), indent=2)
PY
if (( ${#WHY[@]} )); then printf '%s\n' "${WHY[@]}" > "$OUT/DEV"; echo "DEV run (${WHY_S:-${WHY[*]}}): $OUT"; else touch "$OUT/VALID"; echo "VALID: $OUT"; fi
find "$OUT" -name '*.csv' -size +1M -exec gzip -9 {} +
exit "$STATUS"
