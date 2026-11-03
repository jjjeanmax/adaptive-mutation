#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")"
echo "[1/4] Python and dependencies"
python3 --version
python3 -m pip install -r requirements.txt
echo "[2/4] Unit tests"
python3 -m unittest discover -s tests -p 'test_r07_*.py' -v
echo "[3/4] Generate controlled synthetic fixture (plumbing only)"
OUT="results/r07_fixture_$(date -u +%Y%m%dT%H%M%SZ)"
python3 generate_r07_fixture.py --output "$OUT/dataset.jsonl"
echo "[4/4] Run r07 pipeline smoke evaluation"
python3 r07_experiment.py --dataset "$OUT/dataset.jsonl" --output "$OUT/evaluation"
echo "Fixture run complete: $OUT"
echo "IMPORTANT: synthetic fixture results are not empirical validation and must not be reported as real attack-detection performance."
