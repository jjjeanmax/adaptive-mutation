"""Passive replay of two classifier inputs before opening phase references."""
from base64 import b64encode, b64decode
from pathlib import Path
from unittest.mock import patch
import json
import sys
import zlib

import capture277b as previous
from capture277b import old, a, HERE, base, check, verify_or_write
from phase_request_operation_history import OperationHistory, RecentEvents

DEST = HERE/'forecasts279.json'
REFERENCE = '1d171c7e41211360bd69020ad9f1f475cafa496746068a562cd3ae9e8316ff3a'
ARMS = ('baseline', 'recent', 'supported', 'grouped')
FIELDS = (*ARMS, 'evidence')


def pins():
    check(a.c.digest(previous.DEST) == REFERENCE)
    paths = (Path(__file__), HERE/'PLAN279.md', previous.DEST, old.p.f.MODEL,
             a.LAB/'phase_request_operation_history.py',
             a.LAB/'phase_request_opening_series.py', Path(old.__file__))
    return previous.pins() | {f.name:a.c.digest(f) for f in paths}


def reference(item):
    data, n, digest = item
    raw = zlib.decompress(b64decode(data, validate=True))
    check(a.pin(raw) == digest and len(raw) == n*len(previous.ARMS))
    return raw[::len(previous.ARMS)]


def unpack(item, expected):
    data, n, digest = item
    raw = zlib.decompress(b64decode(data, validate=True))
    check(a.pin(raw) == digest and len(raw) == n*len(FIELDS))
    check(raw[::len(FIELDS)] == reference(expected))
    rows = list(zip(*[iter(raw)]*len(FIELDS), strict=True))
    for b, t, u, g, e in rows:
        check(1 <= b <= 63 and 1 <= t <= 63 and e in range(4))
        check(u == b | int(bool(e)) and g in ((1, u) if e >= 2 else (u,)))
    return rows


def replay(fun, args, setup, expected):
    def collect(cls):
        with patch.object(old, 'RoutineChain', cls):
            return list(fun(*args, *setup))
    first = collect(OperationHistory)
    second = collect(RecentEvents)
    raw = bytes(x for v,w in zip(first, second, strict=True)
                for x in (v.baseline, w.possible, v.supported, v.grouped, v.evidence))
    entry = (b64encode(zlib.compress(raw, 9)).decode('ascii'), len(first), a.pin(raw))
    unpack(entry, expected)
    return entry


def capture(root):
    stamp = pins()
    reference_doc = json.loads(previous.DEST.read_bytes())
    check(reference_doc['arms'] == list(previous.ARMS))
    model = old.CompletionModel(json.loads(old.p.f.MODEL.read_bytes()))
    setup = model, old.format262.table()
    sets = json.loads(old.SOURCE.read_bytes())['runs']
    normal, records = {}, {}
    for cause in old.CAUSES:
        for step in old.STEPS:
            k = f'{cause}/{step}'
            normal[k] = replay(old.ordinary, (sets, step, cause), setup,
                               reference_doc['normal'].pop(k))
    for i, rec in enumerate(a.ARCH.m.source(root)):
        for mode in base.MODES:
            k = f'{i}/{mode}'
            records[k] = replay(old.replay, (rec, i, mode), setup,
                                reference_doc['records'].pop(k))
    check(not reference_doc['normal'] and not reference_doc['records'])
    check(len(records) == 12*49 and len(normal) == 20 and pins() == stamp)
    return dict(pins=stamp, fields=FIELDS, normal=normal, records=records,
                delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv) == 3))
