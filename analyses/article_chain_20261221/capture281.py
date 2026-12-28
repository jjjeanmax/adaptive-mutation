"""Freeze paired passive estimates without task labels or current outcomes."""
from base64 import b64decode, b64encode
import json
from pathlib import Path
import sys
import zlib

import live277d as trial
from live277d import HERE, a, check, t, observations
from capture274 import model, verify_or_write
from phase_request_next_exchange import NextExchange


DEST = HERE/'forecasts281.json'
ORIGINAL = '6d4d7a1cd036f514d2fe054826be4acfb1281aa149c87606f6566572ed44162a'
MODES = ('clean', 'silent') + tuple(f'{group}/{mode}' for group in ('client', 'joint')
                                    for mode in trial.MODES[1:])


def pins():
    check(a.c.digest(t.DEST) == ORIGINAL)
    files = [Path(__file__), HERE/'PLAN281.md', HERE/'live264.py', HERE/'live277d.py',
             HERE/'capture274.py', t.DEST, a.LAB/'phase_request_next_exchange.py']
    return t.pins() | {f.name: a.c.digest(f) for f in files}


def prepare(rec, i, mode):
    clients = rec['clients']
    if mode in ('clean', 'silent'):
        return (clients if mode=='clean' else []), i, 'clean', 'clean'
    group, case, offset = mode.split('/')
    step = i + int(offset)
    lost = t.p.f.m.losses(len(clients), case.removeprefix('both_'), 50000 + step)
    kept = [v for v, missing in zip(clients, lost, strict=True) if not missing]
    if group == 'joint':
        return kept, step, case, case+'/'+offset
    check(group=='client')
    return kept, i, 'clean', 'clean'


def replay(rec, i, mode, setup, archive):
    kept, run, case, full = prepare(rec, i, mode)
    # Both views derive from the same retained client rows.
    redacted = [dict(actual_response_binding=v['actual_response_binding'],
                     time_s=v['time_s'], status=v['status']) for v in kept]
    stream = observations(dict(events=rec['events'], mutations=rec['mutations'],
                               clients=redacted), run, case)
    arms = (t.ContinuationHistory(*setup), NextExchange(*setup))
    proofs = ({}, {})
    data = bytearray()
    for at, q, receipts, notice, change, batch in stream:
        for obs, previous in zip(arms, proofs, strict=True):
            data.append(obs.continuation(at, q, receipts, notice=notice, change=change,
                                         proof=previous.get(q.before), notes=batch).joint)
        data.append(int(arms[1].recovered))
        result, witness, size = next(stream)
        for obs, previous in zip(arms, proofs, strict=True):
            ticket = obs.close(result, witness, size=size, access_source=witness is not None)
            check(not obs.broken)
            if q.before != result.after:
                previous.pop(q.before, None)
                previous[result.after] = ticket
    target = archive[f'{i}/{full}']
    check(len(data) == len(target)*3)
    if mode=='clean':
        check(data[::3]==target)
    return (b64encode(zlib.compress(data, 9)).decode('ascii'), len(target),
            a.pin(data), included_losses(rec, kept), full)


def included_losses(rec, kept):
    tokens = {x['actual_response_binding']['request_id'] for x in kept}
    return sum(e['request_id'] not in tokens for e in rec['events'] if t.p.direct(e))


def unpack(entry):
    b, n, digest, removed, full = entry
    data = zlib.decompress(b64decode(b, validate=True))
    check(a.pin(data)==digest and len(data)==3*n and 0<=removed<=n)
    for old, new, active in zip(*[iter(data)]*3, strict=True):
        check(0<old<=63 and 0<new<=63 and active in (0,1))
        check((not active and old==new) or (active and old==63))
    return data[::3], data[1::3], data[2::3]


def originals():
    doc = json.loads(t.DEST.read_bytes())
    check(doc['pins']==t.pins())
    col = t.ARMS.index('joint')
    return {k: bytes(x[col] for x in t.unpack(v)) for k,v in doc['records'].items()}


def capture(root):
    stamp = pins()
    archive = originals()
    setup = model()
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            entry = replay(rec, i, mode, setup, archive)
            unpack(entry)
            records[f'{i}/{mode}'] = entry
        print('finished', i, flush=True)
    check(len(records)==12*98 and pins()==stamp)
    return dict(pins=stamp, records=records, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)==3))
