#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ROOT="results/r07_${STAMP}"
mkdir -p "$ROOT"
# Wait for the log writer to close before archiving the result directory.
(
if [ ! -d .venv ]; then python3 -m venv .venv; fi
source .venv/bin/activate
python -m pip install -r requirements-lock.txt
{ python --version; python -m pip freeze; } > "$ROOT/environment.txt"
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 r07_scenarios.py --output "$ROOT/telemetry.jsonl" --seed 20261107 --families 30
python3 r07_train.py --dataset "$ROOT/telemetry.jsonl" --output "$ROOT/evaluation" --seed 20261107 | tee "$ROOT/console_report.json"
(
 cd "$ROOT"
 sha256sum telemetry.jsonl console_report.json environment.txt evaluation/report.json evaluation/predictions.csv evaluation/manifest.json evaluation/models.joblib evaluation/run.log > SHA256SUMS
)
) 2>&1 | tee "$ROOT/pipeline.log"
tar -czf "results/r07_${STAMP}.tar.gz" -C results "r07_${STAMP}"
echo "RESULT_DIR=$ROOT"
echo "ARCHIVE=results/r07_${STAMP}.tar.gz"
echo "NOTICE: generated telemetry is synthetic; this is pipeline validation, not production detection evidence."
