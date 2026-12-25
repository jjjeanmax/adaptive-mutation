"""Evaluate the boundary-commit rule without consulting participant labels."""
from hashlib import sha256
from pathlib import Path
import sys
import capture149 as a
from capture149 import p, read, save, digest, check, HERE
from phase_request_deferred import DeferredTasks

PIN = '28dbf06c9b7bcb5da72686d71a40addec905b09f85179af541a5ac3a98c54f84'
FAULTS = ('intact', 'boundary', 'lost', 'other', 'future')


def replay(rows, model, fault, mode, index):
    state = DeferredTasks(*model)
    losses = iter(p.m.losses(len(rows), mode, index) if mode != 'empty' else (True,)*len(rows))
    count, answers = 0, []
    for t, batch in a.groupby(rows, key=lambda x: x[0]):
        calls, before, deferred, results, targets = [], [], [], [], []
        for tick, lane, name, sid, after, service, obj, verb, status, src, bit in batch:
            count += 1
            q = a.Query(name, sid, obj, verb)
            call = a.Call(a.Scope('common', str(lane), 1), q, service)
            calls.append(call)
            target = fault != 'intact' and count % 10 == 0
            targets.append(target)
            proof = a.Assignment(a.Call(call.scope, a.Query(*q), service), t-1, t+2)
            if not target:
                before.append(proof)
            elif fault != 'lost':
                if fault == 'other':
                    proof = proof._replace(call=call._replace(scope=a.Scope('common', str(1-lane), 1)))
                deferred.append(proof._replace(received=t+int(fault == 'future')))
            gap = next(losses)
            done = a.Completion(q, after, 200 if gap else status, not gap)
            results.append((done, a.Witness(q, after, t, src, bit) if src else None))
        decisions = state.begin(t, calls, before)
        check(state.valid and all(d.reason != 'expired' for d in decisions))
        for d, target in zip(decisions, targets, strict=True):
            check(not target or (d.mask == a.ALL and not d.bound))
            answers.append((d.mask, d.bound, target))
        ok = state.finish(results, complete=True, corroborations=deferred)
        check(state.valid and (ok or fault in ('other', 'lost', 'future')))
    check(next(losses, None) is None)
    return answers


def affected(rows, persistent=False):
    """Independent positions where the decision must not be used."""
    bad = set()
    for i, row in enumerate(rows):
        if (i+1) % 10 == 0:
            bad.add((row[0], row[1]))
    start = {k: min(t for t, j in bad if j == k) for k in {j for _, j in bad}}
    return [t >= start.get(lane, t+1) if persistent else (t, lane) in bad
            for t, lane, *_ in rows]


def compare(rows, model, mode, index):
    out = {f: replay(rows, model, f, mode, index) for f in FAULTS}
    direct = a.replay(rows, model, 'split', mode=mode, index=index)
    check(out['intact'] == direct)
    boundary, stopped = affected(rows), affected(rows, True)
    for fault in FAULTS[1:]:
        unavailable = boundary if fault == 'boundary' else stopped
        for bad, previous, decision in zip(unavailable, direct, out[fault], strict=True):
            check((decision[0] == 63 and not decision[1]) if bad else decision == previous)
    return out


def runs(root, folder):
    p.provenance(root)
    model = p.models()
    for i, run in enumerate(p.m.source(root)):
        rows = list(a.records(run))
        if len({r[1] for r in rows}) == 2:
            for mode in a.old.MODES:
                yield a.ARCHIVE, str(i), mode, rows, compare(rows, model, mode, i)
    for name, rows in a.public(folder):
        yield a.PUBLIC, name, 'clean', rows, compare(rows, model, 'clean', 0)


def pins():
    check(digest(HERE/'sealed149.json') == PIN and read('sealed149')['pins'] == a.pins())
    return {f.name: digest(f) for f in (Path(__file__), HERE/'PLAN149B.md', HERE/'capture149.py',
                                        p.LAB/'phase_request_deferred.py')}


def collect(root, folder):
    before = pins()
    cases, totals = {}, a.Counter()
    for kind, name, mode, rows, results in runs(root, folder):
        key = '/'.join((kind, name, mode))
        check(key not in cases)
        cases[key] = sha256(p.pack([rows, results])).hexdigest()
        totals[kind + '/' + mode] += len(rows)
    check(totals == {'archive/' + m: 4648 for m in a.old.MODES} | {'public/clean': 3458})
    check(before == pins())
    return dict(pins=before, cases=cases, totals=totals, previous=PIN)


if __name__ == '__main__':
    save('sealed149b', collect(Path(sys.argv[1]), Path(sys.argv[2])), sys.argv[3:])
