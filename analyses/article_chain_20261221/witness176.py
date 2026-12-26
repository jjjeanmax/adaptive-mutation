"""Exhaustive current-field oracle for r08b without the compiled projections."""
from collections import Counter
from pathlib import Path
import sys

from capture168t import PIN, HERE, c, check, digest, forecasts, save
from phase_request_series import Intake, Query

SEALED = 'a126d4dfb5763db5ce78e2e236d987e8b67376546d5a41386e48b3c7ee6483c8'
FIELDS = ('base', 'empty', 'verb', 'service', 'both', 'swap', 'novel', 'observed')
METHODS = ('GET', 'POST')


def direct(obs, name):
    """Cross every observed service with every observed object and fresh symbols."""
    seen = obs.objects.get(name, ())
    hosts = {h for h, _ in seen}
    objects = {o for _, o in seen}
    new_host = max(hosts, default=-1) + 1
    new_obj = max(objects, default=-1) + 1
    unions = {}
    probe = 'counterfactual'
    check(probe not in obs.seen and probe not in obs.votes and not obs.prepared)
    for method in METHODS:
        for host in sorted(hosts | {new_host}):
            union = 0
            for obj in sorted(objects | {new_obj}):
                item = Intake(Query(probe, name, obj, method), host)
                union |= obs._estimate(item).chosen
                del obs.votes[probe]
            unions[method, host] = union
            for key in ((method, None), (None, host), (None, None)):
                unions[key] = unions.get(key, 0) | union
    count = len(METHODS) * (len(hosts)+1) * (len(objects)+1)
    return unions, new_host, count


def replay(raw, run, mode, old, target):
    lost = tuple(c.r.losses(len(raw), mode, run))
    check(sum(lost) == old[0] == target[0])
    baseline = c.recover(old[1:], 3)[2]
    reference = tuple(zip(*c.recover(target[1:], len(FIELDS)), strict=True))
    check(len(raw) == len(baseline) == len(reference))
    obs = c.observer(prepared=False)
    totals = Counter(requests=len(raw), gaps=sum(lost), enumerated=0,
                     empty_histories=0, singleton_both=0)
    for tick, batch in c.r.batches(raw):
        calls = tuple(c.Missing(x.query.request, x.query.before) if lost[j] else x
                      for j, x, _ in batch)
        values = obs.begin(tick, calls, complete=True)
        check(obs.valid)
        for (j, x, _), v in zip(batch, values, strict=True):
            check(baseline[j] == v.chosen)
            row = (v.chosen,) * len(FIELDS)
            if lost[j]:
                name = x.query.before
                check(v.chosen == 63 and obs.ready.get(name) is None)
                unions, fresh, count = direct(obs, name)
                totals.update(enumerated=count, empty_histories=int(not obs.objects.get(name)))
                m = x.query.method
                h = x.service if (m, x.service) in unions else fresh
                other = 'POST' if m == 'GET' else 'GET'
                totals['singleton_both'] += int(unions[m, h].bit_count() == 1)
                # Only here inspect the actual object for the eighth audit column.
                probe = x._replace(query=x.query._replace(request='counterfactual'))
                actual = obs._estimate(probe).chosen
                del obs.votes[probe.query.request]
                check(actual & unions[m, h] == actual)
                row = (v.chosen, unions[None, None], unions[m, None], unions[None, h],
                       unions[m, h], unions[other, h], unions[m, fresh], actual)
            if row != reference[j]:
                raise ValueError((run, mode, j, row, reference[j]))
        check(obs.finish(tuple(link for _, _, link in batch)))
    return dict(totals)


def validate(root):
    check(digest(HERE/'sealed176.json') == SEALED)
    old, target = forecasts(), c.read('sealed176')
    check(target['parent'] == PIN and tuple(target['names']) == FIELDS)
    for file in ('PLAN176.md', 'capture176.py', 'phase_request_projected.py'):
        check(target['pins'][file] == digest((c.model.LAB if file.startswith('phase_') else HERE)/file))
    runs = {}
    totals = {mode: Counter() for mode in ('single', 'bursts')}
    for i, record in enumerate(c.model.b.m.source(root)):
        raw = c.model.b.m.incoming(record)
        key = f'r08b/{i}'
        n, base = old['entries'][key]
        k, expected = target['entries'][key]
        check(n == k == 0)
        runs[key] = {}
        for mode, counts in totals.items():
            result = replay(raw, i, mode, base[mode], expected[mode])
            counts.update(result)
            runs[key][mode] = result
    check(len(runs) == 12 and all(v['requests'] == 6088 for v in totals.values()))
    return dict(sealed168=PIN, sealed176=SEALED, source=digest(Path(__file__)),
                fields=FIELDS, totals=totals, runs=runs)


if __name__ == '__main__':
    save('witness176', validate(Path(sys.argv[1])), sys.argv[2:])
