#!/usr/bin/env sh
# Короткий запуск раннего стенда: три испытания, по одному каждого вида.
# Идёт в отдельной копии папки, поэтому исторические журналы в results/ не меняются.
# Нужны Docker с Compose, curl и Python 3. Результатом опыта этот запуск не считается.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
COPY="$(mktemp -d)/lab01-early"
cp -r "$ROOT_DIR" "$COPY"
cd "$COPY"
find results -mindepth 1 -maxdepth 1 ! -name .gitkeep -exec rm -rf {} +

trap 'docker compose down' EXIT
docker compose up -d --build
printf '%s' "До смены шлюз отвечает: "
curl --retry 20 --retry-delay 1 --retry-all-errors -sS http://127.0.0.1:18080/resource
printf '\n'

RUNS=1 TRIALS=30 SLEEP=0.25 MUTATE_AFTER=2 ./scripts/run_repeated_trials.sh
MUTATE_AFTER_FILTER=2 EXPECTED_TRIALS=30 python3 -B scripts/analyze_repeated_trials.py
cat results/summary_runs.csv results/summary_scenarios.csv
printf '%s\n' "Журналы этого запуска: $COPY/results"
