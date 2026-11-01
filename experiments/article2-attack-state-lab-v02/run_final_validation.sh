#!/usr/bin/env bash
# Same lab02, frozen-instance independent validation. No training or grid search.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
mkdir -p results
RUN="article2_final_$(date -u +%Y%m%dT%H%M%SZ)"
OUT="results/$RUN"
LOG="results/${RUN}_driver.log"
[[ ! -e "$OUT" && ! -e "$LOG" ]] || { echo 'Existing output; refusing overwrite.'; exit 2; }
: > "$LOG"
finish() {
  local code=$?
  trap - EXIT
  set +e
  mkdir -p "$OUT"
  cp "$LOG" "$OUT/driver.log"
  printf '{"exit_code": %d, "complete": %s}\n' "$code" "$([[ $code == 0 ]] && echo true || echo false)" > "$OUT/driver_status.json"
  git rev-parse HEAD > "$OUT/git_commit_host.txt" 2>&1
  git status --short > "$OUT/git_status_host.txt" 2>&1
  docker compose version > "$OUT/compose_version.txt" 2>&1
  docker version > "$OUT/docker_version.txt" 2>&1
  docker compose -f compose.final.yaml config > "$OUT/compose_resolved.yaml" 2>&1
  docker image inspect adaptive-mutation-lab02:r06 > "$OUT/image_inspect.json" 2>&1
  python3 - "$OUT" <<'PY'
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]);dest=root/'evidence_sha256.json'
data={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
      for p in root.rglob('*') if p.is_file() and p!=dest}
dest.write_text(json.dumps(data,indent=2)+'\n')
PY
  tar -czf "${RUN}.tar.gz" "$OUT"
  printf '\nExit code: %s\nEvidence archive: %s/%s.tar.gz\n' "$code" "$PWD" "$RUN"
  exit "$code"
}
trap finish EXIT
# Frozen model is found by SHA-256 under the /data mount, from the previous r05 run.
docker compose -f compose.final.yaml build 2>&1 | tee -a "$LOG"
docker compose -f compose.final.yaml run --rm lab \
  python -m unittest discover -s tests -v 2>&1 | tee -a "$LOG"
docker compose -f compose.final.yaml run --rm \
  --user "$(id -u):$(id -g)" lab \
  python final_validation.py run --output "/data/$RUN" 2>&1 | tee -a "$LOG"
# Recheck with the exact saved source snapshot; write outside the original evidence.
docker compose -f compose.final.yaml run --rm \
  --user "$(id -u):$(id -g)" lab \
  python "/data/$RUN/source_snapshot/final_validation.py" verify "/data/$RUN" \
  --output "/data/${RUN}_recheck" 2>&1 | tee -a "$LOG"
# Retain the second independently executed calculation in the delivery archive.
mv "results/${RUN}_recheck" "$OUT/independent_recheck"
printf 'All acquisition and verification commands completed. No claim of superiority.\n' | tee -a "$LOG"
