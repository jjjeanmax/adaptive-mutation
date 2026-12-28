"""Passive matched controls. No score flags, phase labels or family as features."""
from base64 import b64encode, b64decode
from pathlib import Path
from unittest.mock import patch
import json
import sys
import zlib

import capture279 as prev
import reconcile279 as checked
from capture279 import a, old, base, check, HERE, verify_or_write
from phase_request_operation_history import OperationHistory
from phase_request_repeated_operation import RepeatedOperation
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import OPEN

DEST = HERE/'forecasts279b.json'
SENSORS = HERE/'ordinary247b.json'
FIELDS = ('baseline', 'single_support', 'single', 'single_flag',
          'support', 'repeated', 'flag')


def pins():
    check(a.c.digest(SENSORS) == '38eb9261b2355fc1308324cdf7a02bf52f41d0397379683062ada9e808e4a620')
    check(a.c.digest(checked.DEST) == '09118c18b7b26ad046943a78ef3d394e2a9bfe7c638c9545e1f83814b1625fd4')
    paths = (SENSORS, Path(__file__), HERE/'PLAN279B.md', checked.DEST,
             a.LAB/'phase_request_repeated_operation.py')
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


def inputs(events, cause, step):
    key, receipts = 'waiting', ()
    for i, row in enumerate(events, 1):
        method, service, kind = row[:3]
        q = Call('item'+str(i), key, method, service, kind)
        at = i*step*1_000_000
        yield at, q, receipts
        code, bit = row[3], None
        if kind == OPEN:
            if code == 200:
                bit = True
                key = 'v'+str(i)
            else:
                check(code == 409)
                code, bit = old.CAUSES[cause]
        yield Result(q.token, key, code, False), bit
        receipts = (Seen(q.token, key, at+1),)


def stream(events, cause, step, setup):
    # Exactly one instance of each classifier per original attempt.
    observers = [cls(*setup) for cls in (OperationHistory, RepeatedOperation)]
    proofs = [None, None]
    source = inputs(events, cause, step)
    for at, q, receipts in source:
        v, w = [o.chain(at, q, receipts, proof=p)
                for o, p in zip(observers, proofs, strict=True)]
        check(v.baseline == w.baseline)
        if q.method == 'GET':
            yield (*v, *w[1:])
        result, bit = next(source)
        proofs = [o.close(result, bit, access_source=False) for o in observers]
        check(not any(o.broken for o in observers))


def pack(rows, width):
    raw = bytes(x for row in rows for x in row)
    entry = (b64encode(zlib.compress(raw, 9)).decode('ascii'), len(rows), a.pin(raw))
    check(unpack(entry, width) == rows)
    return entry


def unpack(item, width):
    code, n, seal = item
    data = zlib.decompress(b64decode(code, validate=True))
    check(a.pin(data) == seal and len(data) == width*n)
    rows = list(zip(*[iter(data)]*width, strict=True))
    for row in rows:
        mask = row[0]
        check(1 <= mask <= 63)
        for i in range(1, width, 3):
            add, short, flag = row[i:i+3]
            check(flag in range(4) and add == mask | int(bool(flag)))
            check(short in ((add, 1) if flag >= 2 else (add,)))
    return rows


def capture(root):
    stamp = pins()
    former = checked.open_checked()
    original = json.loads(prev.previous.DEST.read_bytes())
    setup = old.CompletionModel(json.loads(old.p.f.MODEL.read_bytes())), old.format262.table()
    sets = json.loads(old.SOURCE.read_bytes())['runs']
    jobs = json.loads(SENSORS.read_bytes())['runs']
    normal, records = {}, {}
    for cause in old.CAUSES:
        for step in old.STEPS:
            k = f'{cause}/{step}'
            rows = [v for job in sets for v in stream(job['events'], cause, step, setup)]
            normal[k] = pack(rows, len(FIELDS))
    sensors = pack([v for job in jobs for v in stream(job['events'], 'reason', 25, setup)],
                   len(FIELDS))
    with patch.object(old, 'RoutineChain', RepeatedOperation):
        for i, rec in enumerate(a.ARCH.m.source(root)):
            for mode in base.MODES:
                k = f'{i}/{mode}'
                current = list(old.replay(rec, i, mode, *setup))
                control = prev.unpack(former['records'].pop(k), original['records'].pop(k))
                check(all(x.baseline == y[0] for x,y in zip(current, control, strict=True)))
                records[k] = pack(current, 4)
    check(not former['records'] and len(records) == 588 and pins() == stamp)
    return dict(pins=stamp, fields=FIELDS, normal=normal, sensors=sensors, records=records,
                archive_fields=('baseline','support','repeated','flag'),
                corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv) == 3))
