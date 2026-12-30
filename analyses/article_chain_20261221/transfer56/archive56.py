"""Rebuild registered manifests for trials 56–62 without touching capture code."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'closed_loop'))
try:
    from sender.source_history import LAB, NAMESPACES, PICKUP, ROUTING, ZONES, _rewind
finally:
    sys.path.pop(0)
AUDITS = json.loads((HERE/'audits_78d75fd.json').read_bytes())


def _restore(table, name, path, changes, key):
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    if table.get(name) != sha256(raw).hexdigest():
        raise ValueError(f'not the installed source: {name}')
    original = _rewind(changes, key, _rewind(PICKUP, key, raw))
    table[name] = sha256(original).hexdigest()


def as_recorded(live, series):
    """Keep local, guest and earlier manifests intact except for verified deltas."""
    manifest = deepcopy(live)
    key = 'workflow_phase_review/task_service.py'
    if series not in (56, 57, 58, 59, 60, 62):
        raise ValueError('unknown archive')
    table = manifest if series <= 58 else manifest['guest']
    _restore(table, key, LAB/key, ZONES, key)
    replay = 'workflow_phase_review/task_replay.py'
    _restore(table, replay, LAB/replay, ROUTING, replay)
    lineage = 'workflow_phase_review/task_lineage.py'
    _restore(table, lineage, LAB/lineage, NAMESPACES, lineage)
    if series in (59, 60):
        manifest['previous'] = as_recorded(manifest['previous'], series - 1)
    if series in (60, 62):
        folder = 'mandate60' if series == 60 else 'attempt62'
        name = f'audit{series}.py'
        ref = f'{folder}/{name}'
        _restore(manifest['local'], name, HERE.parent/ref, AUDITS, ref)
    return manifest
