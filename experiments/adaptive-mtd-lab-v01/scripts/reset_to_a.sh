#!/usr/bin/env sh
set -eu
NET=adaptive_mtd_lab
docker network disconnect "$NET" adaptive_internal_b || true
docker network disconnect "$NET" adaptive_internal_a || true
docker network connect --alias target "$NET" adaptive_internal_a
printf '%s\n' "Reset complete: target -> internal_a"
