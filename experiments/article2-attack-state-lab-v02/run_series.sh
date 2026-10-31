#!/usr/bin/env bash
# One Article 2 series. Preserve raw files and logs even when a check fails.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
RUN="${1:-article2_r05_$(date -u +%Y%m%dT%H%M%SZ)}"
if [[ ! "$RUN" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  printf 'Invalid run identifier: %s\n' "$RUN" >&2; exit 2
fi
LOGS="results/${RUN}_logs"
if [[ -e "results/$RUN" || -e "$LOGS" || -e "${RUN}.tar.gz" ]]; then
  printf 'Existing run, logs or archive will not be overwritten.\n' >&2; exit 2
fi
mkdir -p -- "$LOGS"
finish() {
  status=$?
  trap - EXIT
  printf '%s\n' "$status" > "$LOGS/exit_code.txt"
  paths=("$LOGS")
  [[ -d "results/$RUN" ]] && paths+=("results/$RUN")
  if tar -czf "${RUN}.tar.gz" -- "${paths[@]}"; then
    printf '\nArchive (exit status %s):\n%s/%s.tar.gz\n' "$status" "$PWD" "$RUN"
  else
    printf 'Archive creation failed; keep the results directory.\n' >&2
    [[ "$status" -eq 0 ]] && status=1
  fi
  exit "$status"
}
trap finish EXIT
cp -- run_series.sh "$LOGS/run_series_used.sh"
if command -v git >/dev/null; then
  git rev-parse HEAD > "$LOGS/git_commit_host.txt"
  git status --short > "$LOGS/git_status_host.txt"
fi
docker compose version > "$LOGS/compose_version.txt"
docker version > "$LOGS/docker_version.txt"
docker compose -f compose.yaml config > "$LOGS/compose_resolved.yaml"
docker compose -f compose.yaml build 2>&1 | tee "$LOGS/build.log"
docker image inspect adaptive-mutation-lab02:r05 > "$LOGS/image_inspect.json"
docker compose -f compose.yaml run --rm -T lab \
  python -m unittest discover -s tests -v 2>&1 | tee "$LOGS/tests.log"
docker compose -f compose.yaml run --rm -T --user "$(id -u):$(id -g)" lab \
  python experiment.py --output "/data/$RUN" \
  --train-repeats 3 --validation-repeats 3 --test-repeats 3 \
  --duration 24 --stage-seconds 2 --action-interval 0.08 \
  --window 0.2 --context-grid 1,2,4 \
  --repeat-episodes --episode-rest 0.5 --seed 952107 --online \
  2>&1 | tee "$LOGS/experiment.log"
docker compose -f compose.yaml run --rm -T lab \
  python verify_saved.py "/data/$RUN" 2>&1 | tee "$LOGS/verify_saved.log"
