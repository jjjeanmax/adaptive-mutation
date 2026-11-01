#!/usr/bin/env bash
# Compatibility name only. The main-branch scientific protocol is not changed.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
case "${1-}" in
  -h|--help)
    printf '%s\n' 'Usage: bash run_final_check.sh [--check-only]' \
      'Uses the main protocol: 216 runs and four online methods.' \
      'This is not the incompatible 432-run ZIP implementation.'
    exit 0 ;;
  ''|--check-only) ;;
  *) printf '%s\n' 'STOP: unsupported argument. Use --help. Nothing started.' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { echo 'STOP: too many arguments.' >&2; exit 2; }
python3 check_final_setup.py
[[ "${1-}" != --check-only ]] || exit 0
printf '%s\n' 'Starting the existing main-branch runner: run_final_validation.sh'
exec bash run_final_validation.sh
