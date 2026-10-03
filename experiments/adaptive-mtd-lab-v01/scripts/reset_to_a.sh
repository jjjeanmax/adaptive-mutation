#!/usr/bin/env sh
set -eu

NET=adaptive_mtd_lab
RESULTS_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/../results" && pwd)"
EVENTS="$RESULTS_DIR/mutations.csv"

if [ ! -f "$EVENTS" ]; then
  printf '%s\n' 'ts,event,from,to,ip' > "$EVENTS"
fi

TS_START=$(date +%s.%N)
printf '%s,%s,%s,%s,%s\n' "$TS_START" reset_start B A 172.28.100.11 >> "$EVENTS"

docker network disconnect "$NET" adaptive_internal_b 2>/dev/null || true
docker network disconnect "$NET" adaptive_internal_a 2>/dev/null || true
docker network connect --ip 172.28.100.11 --alias target "$NET" adaptive_internal_a

TS_END=$(date +%s.%N)
printf '%s,%s,%s,%s,%s\n' "$TS_END" reset_complete B A 172.28.100.11 >> "$EVENTS"
printf '%s\n' "Reset complete: target -> internal_a (172.28.100.11)"
