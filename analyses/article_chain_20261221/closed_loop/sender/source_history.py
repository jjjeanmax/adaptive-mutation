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
INTERMEDIATE = json.loads((HERE/'source_49f0589.json').read_bytes())
SCOPE = json.loads((HERE/'source_30e51bf.json').read_bytes())
ORIGIN = json.loads((HERE/'source_97fc36a.json').read_bytes())
CALLS = json.loads((HERE/'source_6f7815c.json').read_bytes())
ZONES = json.loads((HERE/'source_78d75fd.json').read_bytes())
RECEIVERS = json.loads((HERE/'source_fb62c55.json').read_bytes())
ROUTING = json.loads((HERE/'source_1afebd1.json').read_bytes())
NAMESPACES = json.loads((HERE/'source_6c60dcc.json').read_bytes())
PICKUP = json.loads((HERE/'source_a4bc3c2.json').read_bytes())


def _rewind(deltas, name, raw):
    if name not in deltas:
        return raw
    spec = deltas[name]
    if sha256(raw).hexdigest() != spec['current']:
        raise ValueError(f'unregistered replay code: {name}')
    lines = raw.decode('utf-8').splitlines(keepends=True)
    for start, stop, old in reversed(spec['edits']):
        lines[start:stop] = old
    source = ''.join(lines).encode('utf-8')
    if sha256(source).hexdigest() != spec['original']:
        raise ValueError(f'wrong historical bytes: {name}')
    return source


def at_a4bc3c2(files):
    """Bytes before the optional pickup observer was added."""
    return {name:_rewind(PICKUP,name,raw) for name,raw in files.items()}


def at_6c60dcc(files):
    """Source bytes before job and process identifiers used separate namespaces."""
    return {name:_rewind(NAMESPACES,name,raw) for name,raw in at_a4bc3c2(files).items()}


def at_1afebd1(files):
    """Source bytes before observations carried their registered task key."""
    return {name:_rewind(ROUTING,name,raw) for name,raw in at_6c60dcc(files).items()}


def at_fb62c55(files):
    """Source bytes before cross-task receiver evidence was included."""
    return {name:_rewind(RECEIVERS,name,raw) for name,raw in at_1afebd1(files).items()}


def at_78d75fd(files):
    """Source bytes for trials 48–54 before zone flag history."""
    return {name:_rewind(ZONES,name,raw) for name,raw in at_fb62c55(files).items()}


def before_zone_digests(digests):
    """Verify installed bytes, then compare their predecessor to the archive."""
    result = dict(digests)
    for name in ZONES.keys() | RECEIVERS.keys() | ROUTING.keys() | NAMESPACES.keys() | PICKUP.keys():
        base = Path(name).name
        if name not in ZONES and base not in result:
            continue
        raw = (LAB/name).read_bytes().replace(b'\r\n',b'\n')
        if result.get(base) != sha256(raw).hexdigest():
            raise ValueError(f'inconsistent source digest: {base}')
        result[base] = sha256(at_78d75fd({name:raw})[name]).hexdigest()
    return result


def at_6f7815c(files):
    """Source bytes for posting46 before cross-task service-call validation."""
    return {name:_rewind(CALLS,name,raw) for name,raw in at_78d75fd(files).items()}


def at_97fc36a(files):
    """Hashes of the shared worker and byte trials before the partial-origin fix."""
    return {name:_rewind(ORIGIN,name,raw) for name,raw in at_6f7815c(files).items()}


def at_30e51bf(files):
    """Source bytes for request40 and demand41 before shared side-record checks."""
    return {name:_rewind(SCOPE,name,raw) for name,raw in at_97fc36a(files).items()}


def at_49f0589(files):
    """Source bytes for the obligation36 and binding37 studies."""
    return {name:_rewind(INTERMEDIATE,name,raw) for name,raw in at_30e51bf(files).items()}


def original(name, raw):
    raw = _rewind(PICKUP,name,raw)
    raw = _rewind(NAMESPACES,name,raw)
    raw = _rewind(ROUTING,name,raw)
    raw = _rewind(RECEIVERS,name,raw)
    raw = _rewind(ZONES,name,raw)
    raw = _rewind(CALLS,name,raw)
    raw = _rewind(ORIGIN,name,raw)
    return _rewind(DELTAS,name,_rewind(INTERMEDIATE,name,_rewind(SCOPE,name,raw)))


def collected_sources(files):
    return {name:original(name, raw) for name,raw in files.items()}


def collected_digests(digests):
    """Early manifests use basenames and already computed SHA-256 values."""
    result = dict(digests)
    for name in (DELTAS.keys() | INTERMEDIATE.keys() | SCOPE.keys() |
                 ORIGIN.keys() | CALLS.keys() | ZONES.keys() | RECEIVERS.keys() | ROUTING.keys()
                 | NAMESPACES.keys() | PICKUP.keys()):
        base = Path(name).name
        if base not in result:
            continue
        raw = (LAB/name).read_bytes().replace(b'\r\n',b'\n')
        if result[base] != sha256(raw).hexdigest():
            raise ValueError(f'inconsistent source digest: {base}')
        result[base] = sha256(original(name,raw)).hexdigest()
    return result
