"""Evaluate observable changes against sealed 281A on two loss schedules."""
from base64 import b64encode
import json
from pathlib import Path
import sys
import zlib

import capture281 as f
from capture281 import HERE, a, check, t, observations, model, verify_or_write
from phase_request_changed_exchange import ChangedExchange

DEST = HERE/'forecasts281b.json'
LOCK = "78e288980fa0ee0dae10eca539d56b5b8ff7969a2756cfebab69612f18d614cb"
MODES = f.MODES + tuple('fresh_'+m for m in f.MODES[2:]) + ('opening',)


def pins():
    check(a.c.digest(f.DEST)==LOCK)
    paths = (Path(__file__), HERE/'PLAN281B.md', f.DEST,
             a.LAB/'phase_request_changed_exchange.py')
    return f.pins() | {p.name:a.c.digest(p) for p in paths}


def without_opening(rec):
    # This missingness intervention belongs to the archive, not the observer.
    live = set()
    drop = set()
    for e in rec['events']:
        if t.p.direct(e):
            before, after = e['server_session_before_id'], e['server_session_after_id']
            if before not in live or before!=after:
                drop.add(e['request_id'])
            live.discard(before)
            live.add(after)
    return [v for v in rec['clients'] if v['actual_response_binding']['request_id'] not in drop]


def prepare(rec, i, mode):
    if mode=='opening':
        return without_opening(rec), i, 'clean', 'clean'
    if mode.startswith('fresh_'):
        kept, _, case, full = f.prepare(rec, i+100000, mode[6:])
        _, _, off = mode.split('/')
        return kept, i+int(off), case, full
    return f.prepare(rec, i, mode)


def replay(rec, i, mode, setup, reference):
    kept, run, case, full = prepare(rec, i, mode)
    rows = [{k:v[k] for k in ('actual_response_binding','status','time_s')} for v in kept]
    stream = observations(dict(events=rec['events'], mutations=rec['mutations'],
                               clients=rows), run, case)
    arms = [ChangedExchange(*setup)]
    if reference is None:
        arms.insert(0, t.ContinuationHistory(*setup))
    else:
        check(reference[4]==full and reference[3]==f.included_losses(rec, kept))
        base, original, used = f.unpack(reference)
    proofs = [{} for _ in arms]
    data = bytearray()
    for j,(at,q,receipts,notice,change,batch) in enumerate(stream):
        if reference is not None:
            data.append(base[j])
        for obs, history in zip(arms, proofs, strict=True):
            data.append(obs.continuation(at, q, receipts, notice=notice, change=change,
                                         proof=history.get(q.before), notes=batch).joint)
        active = arms[-1].recovered
        data.append(int(active))
        if reference is not None:
            check(not active or (used[j] and data[-2]==original[j]))
        result, witness, size = next(stream)
        for obs, history in zip(arms, proofs, strict=True):
            ticket = obs.close(result, witness, size=size, access_source=witness is not None)
            check(not obs.broken)
            if q.before != result.after:
                history.pop(q.before, None)
                history[result.after] = ticket
    return (b64encode(zlib.compress(data, 9)).decode('ascii'), len(data)//3, a.pin(data),
            f.included_losses(rec, kept), full)


def capture(root):
    stamp = pins()
    initial = json.loads(f.DEST.read_bytes())
    check(initial['pins']==f.pins())
    setup = model()
    records = {}
    runs = list(a.ARCH.m.source(root))
    for modes in (f.MODES, MODES[len(f.MODES):]):
        for i,rec in enumerate(runs):
            for mode in modes:
                key = f'{i}/{mode}'
                control = initial['records'].pop(key) if mode in f.MODES else None
                entry = replay(rec, i, mode, setup, control)
                f.unpack(entry)
                records[key] = entry
            print('finished', modes[0], i, flush=True)
    check(not initial['records'] and len(records)==12*195 and pins()==stamp)
    return dict(pins=stamp, records=records, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)==3))
