#!/usr/bin/env bash
# Run on SOC as lab02 after an explicit, hash-verified source upload.
set -euo pipefail
umask 077
readonly ROOT=/opt/lab02/estimator
[[ $# == 1 && $1 =~ ^r07-[a-f0-9]{16}$ ]] || { echo 'Expected one reviewed release ID.' >&2; exit 1; }
readonly RELEASE="$ROOT/releases/$1"
[[ -d "$RELEASE" && ! -L "$RELEASE" && -f "$ROOT/.managed-soc-runtime" ]] || exit 1
cd -- "$RELEASE"
python3 - "$RELEASE" <<'PY'
import hashlib,json,os,sys
from pathlib import Path
p=Path(sys.argv[1]);root=Path('/opt/lab02/estimator')
if p.resolve()!=p or p.parent!=root/'releases':raise SystemExit('Release escapes managed scope')
manifest=json.loads((p/'runtime-manifest.json').read_text())
for name,sha in manifest['files_sha256'].items():
    rel=Path(name)
    if rel.is_absolute() or '..' in rel.parts or rel.as_posix()!=name:raise SystemExit('Invalid release member')
    file=p/rel
    if not file.is_file() or file.is_symlink() or file.resolve()!=file:raise SystemExit('Unexpected release file')
    if hashlib.sha256(file.read_bytes()).hexdigest()!=sha:raise SystemExit('Release checksum mismatch: '+name)
PY
LOCK_SHA=$(sha256sum requirements-lock.txt); LOCK_SHA=${LOCK_SHA%% *}
readonly VENV="$ROOT/venvs/deps-${LOCK_SHA:0:16}"
[[ ! -L "$VENV" ]] || { echo 'Unexpected venv symlink.' >&2; exit 1; }
if [[ ! -e "$VENV" ]]; then python3 -m venv "$VENV"; fi
"$VENV/bin/python" - "$VENV" <<'PY'
import sys
from pathlib import Path
if Path(sys.prefix)!=Path(sys.argv[1]) or sys.prefix==sys.base_prefix:
    raise SystemExit('Refusing package installation outside the dedicated venv')
PY
"$VENV/bin/python" -m pip install --disable-pip-version-check --only-binary=:all: -r requirements-lock.txt
"$VENV/bin/python" -m pip check
"$VENV/bin/python" evaluator_runtime.py --help >"$ROOT/logs/$1.runtime-help.txt"
"$VENV/bin/python" enterprise_context.py --help >"$ROOT/logs/$1.context-help.txt"
"$VENV/bin/python" verify_runtime.py >"$ROOT/logs/$1.verification.json"
"$VENV/bin/python" - "$ROOT" "$RELEASE" "$VENV" <<'PY'
import json,os,sys
from pathlib import Path
root,release,venv=map(Path,sys.argv[1:])
state={'status':'ready_for_observation_files','release':str(release),'venv':str(venv),
       'listener_started':False,'collector_contract_required':True}
for name,target in [('current',release),('current-venv',venv)]:
    link=root/name
    if link.exists() and not link.is_symlink():raise SystemExit('Refusing to replace non-link '+name)
    if link.is_symlink() and not link.resolve().is_relative_to(root):raise SystemExit('Unexpected existing pointer')
    pending=root/(name+'.pending-'+str(os.getpid()))
    pending.symlink_to(target);os.replace(pending,link)
temporary=root/'runtime-state.json.pending'
temporary.write_text(json.dumps(state,indent=2)+'\n');os.replace(temporary,root/'runtime-state.json')
PY
printf 'SOC_RUNTIME_READY %s\n' "$RELEASE"
