#!/usr/bin/env sh
set -eu
NET=adaptive_mtd_lab
# Remove the old active instance and give the logical alias 'target' to B.
docker network disconnect "$NET" adaptive_internal_a || true
docker network disconnect "$NET" adaptive_internal_b || true
docker network connect --alias target "$NET" adaptive_internal_b
printf '%s\n' "Mutation complete: target -> internal_b"
