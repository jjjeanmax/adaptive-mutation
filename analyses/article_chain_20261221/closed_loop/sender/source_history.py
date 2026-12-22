"""Reconstruct the bytes sent to the original trials. Never execute a patch.

The live code runs the replay. Both the installed revision and the rebuilt
historical bytes are checked. The original signed-off archival digests are
still compared by each study. This module is never imported by a collector.
"""
from hashlib import sha256
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
LAB = HERE.parents[3]/'experiments'/'article2-attack-state-lab-v02'
DELTAS = json.loads((HERE/'source_4ec7204.json').read_bytes())


def original(name, raw):
    if name not in DELTAS:
        return raw
    spec = DELTAS[name]
    if sha256(raw).hexdigest() != spec['current']:
        raise ValueError(f'unregistered replay code: {name}')
    lines = raw.decode('utf-8').splitlines(keepends=True)
    for start, stop, old in reversed(spec['edits']):
        lines[start:stop] = old
    source = ''.join(lines).encode('utf-8')
    if sha256(source).hexdigest() != spec['original']:
        raise ValueError(f'wrong historical bytes: {name}')
    return source


def collected_sources(files):
    return {name:original(name, raw) for name,raw in files.items()}


def collected_digests(digests):
    """Early manifests use basenames and already computed SHA-256 values."""
    result = dict(digests)
    for name in DELTAS:
        base = Path(name).name
        if base not in result:
            continue
        raw = (LAB/name).read_bytes().replace(b'\r\n',b'\n')
        if result[base] != sha256(raw).hexdigest():
            raise ValueError(f'inconsistent source digest: {base}')
        result[base] = sha256(original(name,raw)).hexdigest()
    return result
