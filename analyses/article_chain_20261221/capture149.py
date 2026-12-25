"""Reproduce the two controlled interleavings. Only release aggregate commitments."""
from collections import Counter
from hashlib import sha256
from itertools import groupby
from pathlib import Path
import sys

import checked143 as old
import outside140 as ext
from checked143 import check, digest, p, HERE, Query, Completion, Witness, read, save
from phase_request_tasks import Tasks, Scope, Call, Assignment, ALL

PREVIOUS = 'b8cad04ef3b1725ff306e7036bd97f27e794856c61a2a73262f7d41e9130217d'
PUBLIC = 'public'
ARCHIVE = 'archive'


def records(run):
    links, services, resources = {}, {}, {}
    copies = {k: (src, bit) for k, src, bit in old.v.s.a.support(run['events'])}
    for t, (name, before, obj, method), (after, status) in p.m.incoming(run):
        lane = links.setdefault(before, len(set(links.values())))
        check(links.setdefault(after, lane) == lane)
        source, flag = copies[name, before, after, obj[0]]
        # Shift the entire conditional clock by 1 ns to reserve tick 0.
        yield (t + 1, lane, name, before, after, services.setdefault(obj[0], len(services)),
               resources.setdefault(obj, len(resources)), method, status, source, flag)


def public(folder):
    for package in ext.PACKAGES:
        workload = list(ext.azure(folder, package).values())
        for i in range(0, len(workload), 2):
            pair = workload[i:i+2]
            objects, rows = {}, []
            for j in range(max(map(len, pair))):
                for lane, task in enumerate(pair):
                    if j < len(task):
                        method, obj, status = task[j]
                        resource = objects.setdefault((lane, obj), len(objects))
                        rows.append((j+1, lane, str(len(rows)), 's', 's', 0,
                                     resource, method, status, None, None))
            yield package + '/' + str(i//2), rows


def replay(rows, model, method='split', *, mode='clean', index=0):
    """The fault generator is outside Tasks. No result or label in begin()."""
    check(method in ('split', 'mixed', 'late', 'foreign', 'alias'))
    state = Tasks(*model)
    lost = iter(p.m.losses(len(rows), mode, index) if mode != 'empty' else (True,) * len(rows))
    count = 0
    aliases = {}
    out = []
    for t, batch in groupby(rows, key=lambda x: x[0]):
        calls, proofs, updates, bad = [], [], [], []
        for tick, lane, name, sid, after, svc, obj, verb, status, src, flag in batch:
            count += 1
            if method == 'mixed':
                lane, sid, after = 0, 'shared', 'shared'
            if method == 'alias':
                sid = aliases.setdefault(sid, 'key' + str(len(aliases)))
                after = aliases.setdefault(after, 'key' + str(len(aliases)))
                name = 'request' + str(count)
            scope = Scope('common', str(lane) if method != 'alias' else 'other' + str(9-lane), 1)
            q = Query(name, sid, obj, verb)
            call = Call(scope, q, svc)
            corrupt = count % 10 == 0 and method in ('late', 'foreign')
            bad.append(corrupt)
            second = Scope('common', str(1-lane), 1) if corrupt and method == 'foreign' else scope
            proof = Assignment(Call(second, Query(*q), svc),
                               t if corrupt and method == 'late' else t-1, t+1)
            calls.append(call)
            proofs.append(proof)
            gap = next(lost)
            w = Witness(q, after, t, src, flag) if src else None
            updates.append((Completion(q, after, 200 if gap else status, not gap), w))
        replies = state.begin(t, calls, proofs[::-1])
        check(state.valid and len(replies) == len(calls))
        for answer, faulty in zip(replies, bad, strict=True):
            check(answer.reason != 'expired')
            if faulty:
                check(not answer.bound and answer.mask == ALL)
            if method not in ('late', 'foreign'):
                check(answer.bound)
            out.append((answer.mask, answer.bound, faulty))
        check(state.finish(updates[::-1], complete=True))
    check(len(out) == len(rows) and next(lost, None) is None)
    return out


def runs(root, folder):
    p.provenance(root)
    check(digest(HERE / 'times143c.json') == PREVIOUS)
    previous = read('times143c')['batches']
    model = p.models()
    for i, run in enumerate(p.m.source(root)):
        rows = list(records(run))
        for mode in old.MODES:
            result = {k: replay(rows, model, k, mode=mode, index=i) for k in ('mixed', 'split')}
            baseline = p.unpack(previous[f'256/{mode}/{i}/0'][1])
            check([x[0] for x in result['split']] == [x[0] for x in baseline])
            if mode == 'clean':
                check(replay(rows, model, 'alias') == result['split'])
                if len({r[1] for r in rows}) == 2:
                    for m in ('late', 'foreign'):
                        result[m] = replay(rows, model, m)
            yield ARCHIVE, str(i), mode, rows, result
    for name, rows in public(folder):
        result = {k: replay(rows, model, k) for k in ('mixed', 'split')}
        for lane in (0, 1):
            only = [r for r in rows if r[1] == lane]
            if only:
                check(replay(only, model) == [v for r, v in zip(rows, result['split']) if r[1] == lane])
        yield PUBLIC, name, 'clean', rows, result


def pins():
    paths = [Path(__file__), HERE/'PLAN149.md', HERE/'intervals149.py', HERE/'history138.json',
             HERE/'table139.json', HERE/'sources140.json', HERE/'outside140.py', HERE/'request139.py']
    paths.extend(p.LAB / ('phase_request_' + n + '.py') for n in
                 ('tasks', 'checked', 'ready', 'switch', 'observer', 'history',
                  'partial', 'run', 'receive', 'transition'))
    return {f.name: digest(f) for f in paths}


def collect(root, folder):
    before = pins()
    cases, totals = {}, Counter()
    for category, name, mode, rows, result in runs(root, folder):
        key = '/'.join((category, name, mode))
        check(key not in cases)
        cases[key] = sha256(p.pack([rows, result])).hexdigest()
        totals[category + '/' + mode] += len(rows)
    check(totals == {'archive/' + mode: 6088 for mode in old.MODES} | {'public/clean': 3458})
    check(before == pins())
    return dict(pins=before, cases=cases, totals=totals, previous=PREVIOUS)


if __name__ == '__main__':
    save('sealed149', collect(Path(sys.argv[1]), Path(sys.argv[2])), sys.argv[3:])
