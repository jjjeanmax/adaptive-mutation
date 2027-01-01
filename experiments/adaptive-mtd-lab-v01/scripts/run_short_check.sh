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

python3 -B -X utf8 -c '
import csv
with open("results/summary_runs.csv", encoding="utf-8", newline="") as handle:
    rows = {row["scenario"]: row for row in csv.DictReader(handle)}
number = lambda kind, name: int(rows[kind][name])
checks = [
    ("есть все три испытания", sorted(rows) == ["adaptive", "cached", "legit"]),
    ("до смены отвечали все", all(number(k, "pre_successes") == number(k, "pre_attempts") > 0 for k in rows)),
    ("после смены были обращения", all(number(k, "post_attempts") > 0 for k in rows)),
    ("прежний адрес после смены не отвечает", number("cached", "post_successes") == 0),
    ("клиент с обновлением вернул доступ", number("adaptive", "recon_actions") >= 1 and number("adaptive", "post_successes") > 0),
    ("штатный клиент работает", number("legit", "post_successes") > 0),
]
for text, good in checks:
    print(("ОК          " if good else "НЕТ         ") + text)
raise SystemExit(0 if all(good for _, good in checks) else 1)
'
