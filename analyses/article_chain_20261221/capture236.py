"""Store the predictions before joining any phase labels. No live execution."""
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import sys

import score234 as s
import capture232 as p
import capture234c as codec
import score232
import live233 as z
from capture234 import HERE, a, check, f, verify_or_write, DispatchModel, GAP, MODES
from phase_request_opening_scope import (BoundHistory, History, Change, outcome,
                                         widen)
from phase_request_interrupted import Interrupted
from phase_request_worker_history import Receiver
from phase_request_prior_access import PriorAccess

DEST = HERE/'forecasts236.json'
LABELS = ('base', 'access', 'change', 'http', 'matched', 'late', 'wrong',
          'boundary', 'joint')
EARLY = ('base', 'access', 'change', 'some', 'every', 'late', 'wrong')


def pins():
    paths = (Path(__file__), HERE/'PLAN236.md', HERE/'live233.py',
             HERE/'recover141.py', HERE/'capture234c.py',
             a.LAB/'phase_request_opening_scope.py')
    return dict(local=s.h.pins(), reference=s.LOCK, earlier=p.pins(), control=score232.LOCK,
                added={x.name:a.c.digest(x) for x in paths})


def change(rec):
    if not rec['mutations']:
        return None
    t, = rec['mutations']
    start, seen = s.h.alerts(rec, 0)
    check(t['from'] != t['to'])
    return start, seen, t['from'], t['to']


def visible(record, aliases, at, *, late=False, wrong=False):
    if record is None:
        return None
    ended, received, old, new = record
    received += GAP if late else 0
    service = new if wrong else old
    if received >= at or service not in aliases:
        return None
    return Change(aliases[service], ended, received)


def notices(record, aliases, at):
    return (visible(record, aliases, at), visible(record, aliases, at, late=True),
            visible(record, aliases, at, wrong=True))


def bind(calls, results, tracker):
    # The validated close ledger links the final alias even after chained
    # rotations within a group. No group member sees this mapping at issue.
    for i, result in enumerate(results):
        name = result.after
        for q, r in zip(calls[i+1:], results[i+1:], strict=True):
            if name == q.before:
                name = r.after
        yield tracker.live[name][0]


def local(rec, i, mode, model, prior):
    alert = s.h.alerts(rec, 0)
    record = change(rec)
    machine = Interrupted('notice')
    workers = {k:Receiver(k,model) for k in (-1,0,1)}
    http, matched = BoundHistory(), BoundHistory()
    evidence = {k:v for k, kind, v in z.support.support(rec['events']) if kind=='auth'}
    sources = iter(f.m.incoming(rec))
    aliases = {}
    raw = bytearray()
    position = 0
    for at, calls, receipts, results, _ in z.inputs(rec, i, mode, set()):
        note = None
        if alert and alert[1] < at:
            note, alert = alert, None
        group = [next(sources) for _ in calls]
        for (stamp, (token, _, (service, _), _), _), call in zip(group,calls,strict=True):
            check(stamp == at and token == call.token)
            check(aliases.setdefault(service, len(aliases)) == call.service)
        now, late, wrong = notices(record, aliases, at)
        for work in machine.issue(at,calls,receipts,notice=note):
            q, lane = work.call, work.confirmed
            worker = workers[work.claimed]
            worker.post(work)
            pair = worker.choose(q.token,work)
            check(pair == prior[position])
            position += 1
            base = pair[0]
            args = at, lane, q.method, q.service
            test = http.additions(*args, now)
            alt = matched.additions(*args, now)
            row = (base, widen(base,alt,change=False), widen(base,alt,opening=False),
                   widen(base,test), widen(base,alt), widen(base,matched.additions(*args,late)),
                   widen(base,matched.additions(*args,wrong)),
                   widen(base,alt,opening=False,change=False,boundary=True),
                   widen(base,alt,boundary=True))
            check(len(row) == len(LABELS) and all(v & base == base for v in row))
            raw.extend(row)
        machine.close(results)
        left, right = [], []
        for lane, q, y, item in zip(bind(calls,results,machine),calls,results,group,strict=True):
            identity = q.token, q.before, y.after, item[1][2][0]
            key = lane, q.method, q.service
            args = q.method, q.kind, y.status
            left.append((*key, outcome(*args)))
            right.append((*key, outcome(*args, witness=evidence.get(identity),
                                       rotated=q.before!=y.after)))
        http.close(at,tuple(left))
        matched.close(at,tuple(right))
    check(position == len(prior) and next(sources,None) is None)
    return bytes(raw)


def stream(rec):
    # Service IDs are assigned in order of observation, not from a final
    # service map. An unobserved replacement cannot be a past opening.
    aliases = {}
    record = change(rec)
    for at, j, item, status in p.timed(rec):
        if j is None:
            yield at, None, item, status
        else:
            name = rec['events'][j]['target']
            check(aliases.setdefault(name, len(aliases)) == item[1])
            yield at, notices(record,aliases,at), item, status


def replay(events, i, mode, spec, flip=False):
    machine = PriorAccess(*spec)
    machine.tracker = History()
    n = sum(row[1] is not None for row in events)
    lost = iter(a.ARCH.m.losses(n, mode.removeprefix('both_'), i))
    raw = bytearray()
    for at, signals, item, status in events:
        if signals is None:
            check(machine.returned(at,item^flip,status))
            continue
        method, service, kind = item
        hidden = next(lost)
        base = machine.begin(at,method,service,0 if hidden else kind)[0]
        now, late, wrong = signals
        choices = machine.tracker.additions
        some, every = choices(now)
        row = (base, widen(base,some,change=False), widen(base,some,opening=False),
               widen(base,some), widen(base,every), widen(base,choices(late)[0]),
               widen(base,choices(wrong)[0]))
        check(len(row) == len(EARLY) and all(x & base == base for x in row))
        raw.extend(row)
        check(machine.closed(None if hidden else status))
    check(not machine.tracker.reason and len(raw)==n*len(EARLY))
    return bytes(raw)


def init():
    global SPEC
    SPEC = p.models()


def job(args):
    i, events = args
    for_mode = []
    for mode in MODES:
        raw = replay(events, i, mode, SPEC)
        check(raw == replay(events, i, mode, SPEC, True))
        for_mode.append(raw)
    return for_mode


def capture(root, folder):
    stamp = pins()
    past = s.load()
    old = json.loads(p.SEAL.read_bytes())
    check(verify_or_write(p.SEAL,old,False)==score232.LOCK and old['pins']==p.pins())
    model = DispatchModel(json.loads(f.MODEL.read_bytes()))
    records = {}
    for i, rec in enumerate(f.m.source(root)):
        for mode in MODES:
            key = f'{i}/{mode}'
            prior = s.h.decode(past[key+'/notice'])
            raw = local(rec,i,mode,model,prior)
            records['r08b/'+key] = codec.encode(raw)
    check(len(records) == 24)
    with ProcessPoolExecutor(max_workers=4, initializer=init) as pool:
        for part in a.PARTS:
            work = ((i,list(stream(rec))) for i,rec in enumerate(a.source(folder,part)))
            totals = dict.fromkeys(MODES,0)
            for i, output in enumerate(pool.map(job, work)):
                for mode, raw in zip(MODES,output,strict=True):
                    key = f'{part}/{i}/{mode}'
                    prior = bytes(r[2] for r in p.decode(old['records'][key]))
                    check(raw[::len(EARLY)] == prior)
                    totals[mode] += len(prior)
                    records[key] = codec.encode(raw)
            check(totals == dict.fromkeys(MODES,a.N[part]))
            print(part, totals, flush=True)
    check(len(records)==672 and stamp==pins())
    return dict(pins=stamp, local=list(LABELS), earlier=list(EARLY), records=records)


if __name__ == '__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1]),Path(sys.argv[2])), len(sys.argv)==4))
