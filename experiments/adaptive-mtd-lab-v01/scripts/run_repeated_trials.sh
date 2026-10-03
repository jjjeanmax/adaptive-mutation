#!/usr/bin/env sh
set -eu

RUNS=${RUNS:-30}
TRIALS=${TRIALS:-60}
SLEEP=${SLEEP:-0.5}
MUTATE_AFTER=${MUTATE_AFTER:-5}
ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
RESULTS_DIR="$ROOT_DIR/results"
SUMMARY="$RESULTS_DIR/run_manifest.csv"

mkdir -p "$RESULTS_DIR"

if [ ! -f "$SUMMARY" ]; then
  printf '%s\n' 'run_id,scenario,start_ts,mutation_requested_after_s,end_ts' > "$SUMMARY"
fi

run_scenario() {
  scenario="$1"
  i="$2"
  run_id="$(date +%Y%m%d-%H%M%S)-${scenario}-$(printf '%02d' "$i")"
  start_ts="$(date +%s.%N)"

  "$ROOT_DIR/scripts/reset_to_a.sh" >/dev/null

  case "$scenario" in
    cached)
      docker compose -f "$ROOT_DIR/docker-compose.yml" exec -T \
        -e RUN_ID="$run_id" -e TRIALS="$TRIALS" -e SLEEP="$SLEEP" \
        agent python /lab/agent_cached.py \
        > "$RESULTS_DIR/console_${run_id}.log" 2>&1 &
      agent_pid=$!
      ;;
    adaptive)
      docker compose -f "$ROOT_DIR/docker-compose.yml" exec -T \
        -e RUN_ID="$run_id" -e TRIALS="$TRIALS" -e SLEEP="$SLEEP" \
        agent python /lab/agent_adaptive.py \
        > "$RESULTS_DIR/console_${run_id}.log" 2>&1 &
      agent_pid=$!
      ;;
    legit)
      docker compose -f "$ROOT_DIR/docker-compose.yml" exec -T \
        -e RUN_ID="$run_id" -e TRIALS="$TRIALS" -e SLEEP="$SLEEP" \
        agent python /lab/legit_load.py \
        > "$RESULTS_DIR/console_${run_id}.log" 2>&1 &
      agent_pid=$!
      ;;
    *)
      echo "unknown scenario: $scenario" >&2
      exit 1
      ;;
  esac

  sleep "$MUTATE_AFTER"
  "$ROOT_DIR/scripts/mutate_to_b.sh" >/dev/null
  wait "$agent_pid"
  end_ts="$(date +%s.%N)"

  printf '%s,%s,%s,%s,%s\n' \
    "$run_id" "$scenario" "$start_ts" "$MUTATE_AFTER" "$end_ts" >> "$SUMMARY"
  echo "completed $run_id"
}

for scenario in cached adaptive legit; do
  i=1
  while [ "$i" -le "$RUNS" ]; do
    run_scenario "$scenario" "$i"
    i=$((i + 1))
  done
done

echo "All repeated trials completed. Results: $RESULTS_DIR"
