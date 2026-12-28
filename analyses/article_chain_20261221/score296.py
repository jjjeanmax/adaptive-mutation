"""Offline independent audit of frozen 296 forecasts. No model or collector imports."""
from bisect import bisect_left
from collections import Counter
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
OUT = HERE / 'scores296.json'
PINS = {
    'forecasts296.json': '2e1880b17db27c693fa790b00896022cda5bee3e98be355565f0e338902ce99d',
    'forecasts296c.json': '518b03fb559683b6f4a2a9ea4bc460162f7b0f527343a83f5c0d40a04caa15f7',
    'references296.json': 'f8e892308842d408c23bb20136cd8cb0096990b47f03e08cb3e3e173d17c4934',
    'intervals289e.json': '0a0e1c3ad2a4340afa19e1c6ca11e6ecff96fa08144ead099948e5ac9b01f9ec',
}
OWNER = ((25613093674, 4), (25691781302, 1))
POSITIONS = ('prior', 'first', 'second', 'next')
DELAYS = (0, 250, 1000, 5000, 10000, 30000, 60000)


def check(ok):
    if not ok:
        raise ValueError('inconsistent 296 projection')


def read(name):
    return json.loads((HERE / name).read_bytes())


def digest(name):
    p = (LAB if name.startswith('phase_') else HERE) / name
    return sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def ms(s):
    dt = datetime.fromisoformat(s)
    check(dt.utcoffset() == timedelta(0) and dt.microsecond % 1000 == 0)
    return (dt - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(milliseconds=1)


def merge(base, extra):
    for k, row in extra.items():
        for field, value in row.items():
            check(base.setdefault(k, {}).setdefault(field, value) == value)
    return base


def verify_snapshot(rows, events, jobs):
    """Binary search of strictly earlier branch updates, including lost-data controls."""
    updates = read('branch296.json')
    times = [ms(r['at']) for r in updates]
    check(all(a['after'] == b['before'] and x < y for a, b, x, y in
              zip(updates, updates[1:], times, times[1:])))
    docs = read('documents296.json')
    files = merge(read('manifests296.json'), docs['manifests'])
    registry = merge(read('registered296.json'), docs['registry'])
    boundaries = [(ms(j['active']), ms(j['closed']), j) for j in jobs.values()]
    missing = ('branch', 'registry', 'manifest')
    check(set(rows) == set(missing) | {f'{d}/{g}' for d in DELAYS for g in (0, 1000)})
    for case, answers in rows.items():
        delay, guard = (0, 0) if case in missing else map(int, case.split('/'))
        for (t, name, proposed, _), answer in zip(events, answers, strict=True):
            cut = t - guard
            limit = cut - delay
            i = bisect_left(times, limit)
            if i < len(times) and times[i] == limit:
                check(answer == ['unknown', 'unknown', None, None, None])
                continue
            i -= 1 + int(case == 'branch')
            possible = [j for a, b, j in boundaries if a < cut < b]
            task = (possible[0] if len(possible) == 1 and
                    all(cut not in (a, b) for a, b, _ in boundaries) else None)
            direct = 'unknown'
            age = changed = None
            if i >= 0 and case != 'manifest':
                rev = updates[i]['after']
                expected = files[rev][name]
                if expected:
                    check(times[i] + delay < cut)
                    age = cut - times[i]
                    stamp = registry[name][expected]
                    prior = case != 'registry' and stamp is not None and ms(stamp) < cut
                    if proposed == expected and not prior:
                        direct = 'declared'
                    elif proposed != expected and prior:
                        direct = 'conflict'
                    if task:
                        begin = ms(task['active'])
                        if times[i] < begin and rev == task['revision']:
                            changed = False
                        elif times[i] > begin and updates[i]['before'] == task['revision']:
                            changed = True
            linked = direct if changed is not None else 'unknown'
            check(answer == [direct, linked, age, changed, task and task['job']])
    return len(events) * len(rows)


def summary(events, values, pattern):
    matrix = {}
    counts = {k: Counter() for k in POSITIONS}
    for (_, name, _, pos), answer in zip(events, values, strict=True):
        counts[POSITIONS[pos]][answer] += 1
        matrix.setdefault(name, [None] * 4)[pos] = answer
    signs = [tuple(x == y for x, y in zip(group, pattern, strict=True))
             for group in matrix.values()]
    known = set(pattern)
    return dict(by_position=counts, names=len(matrix),
                complete=sum(all(x in known for x in group) for group in matrix.values()),
                expected_four=sum(all(row) for row in signs),
                prior_and_first=sum(a and b for a, b, _, _ in signs),
                second_and_next=sum(c and d for _, _, c, d in signs))


def group_jobs(events, keys, jobs, refs):
    grouped = {}
    alignment = {k: Counter() for k in POSITIONS}
    for (_, name, version, pos), key in zip(events, keys, strict=True):
        row = jobs.get(key)
        if key is not None:
            check(row is not None)
            grouped.setdefault(str(key), [0] * 4)[pos] += 1
        expected = refs[name + '@' + version] if pos in (0, 3) else None
        reference = (OWNER[pos-1] if pos in (1, 2) else
                     (expected['run'], expected['attempt']) if expected else None)
        state = ('no_reference' if not reference else 'no_job' if not row else
                 'agrees' if (row['run'], row['attempt']) == reference else 'different')
        alignment[POSITIONS[pos]][state] += 1
        if state == 'agrees' and expected:
            check(expected['revision'] == row['revision'])
    return dict(jobs=grouped, distinct_jobs=len(grouped), reference=alignment)


def audit():
    check(all(digest(k) == v for k, v in PINS.items()))
    first, second = read('forecasts296.json'), read('forecasts296c.json')
    for forecast in first, second:
        check(all(digest(k) == v for k, v in forecast['pins'].items()))
    pairs = read('pairs296.json')
    previous = read('intervals289e.json')
    job_rows = read('jobs296.json')['jobs']
    jobs = {j['job']: j for j in job_rows}
    check(len(jobs) == len(job_rows) == len({(j['run'], j['attempt']) for j in job_rows}))
    for old in previous['jobs']:
        check(all(jobs[old['job']][k] == v for k, v in old.items()))
    check(len(pairs) == 42 and all(len(g) == 4 for g in pairs.values()))
    check(previous['receipts'] == sorted([e['at'] for e in g[1:3]] for g in pairs.values()))
    events = sorted((ms(e['at']), name, e['version'], pos)
                    for name, group in pairs.items() for pos, e in enumerate(group))
    check(len({(name, version) for _, name, version, _ in events}) == 168)
    n = verify_snapshot(second['rows'], events, jobs)
    refs = read('references296.json')
    check(len(refs) == 84)
    comparisons = {}
    for key, rows in first['rows'].items():
        out = summary(events, [r[0] for r in rows], ('match', 'different', 'different', 'match'))
        out.update(group_jobs(events, [r[1] for r in rows], jobs, refs))
        out['registered_before_start'] = [sum(r[2] is True for e, r in zip(events, rows)
                                               if e[3] == i) for i in range(4)]
        out['revised'] = sum(r[3] for r in rows)
        comparisons[key] = out
    branch = {}
    for key, rows in second['rows'].items():
        out = group_jobs(events, [r[4] for r in rows], jobs, refs)
        for i, method in enumerate(('direct', 'linked')):
            out[method] = summary(events, [r[i] for r in rows],
                                  ('declared', 'conflict', 'conflict', 'declared'))
        out['revised'] = sum(r[3] is True for r in rows)
        branch[key] = out
    retro = {}
    docs = read('manifests296.json')
    for t, name, prop, pos in events:
        if pos in (1, 2):
            continue
        origin = refs[name + '@' + prop]
        item = retro.setdefault(POSITIONS[pos], {})
        k = 'missing' if not origin else f"{origin['run']}/{origin['attempt']}"
        version = docs[origin['revision']][name] if origin else None
        finding = 'unknown' if not version else 'match' if version == prop else 'different'
        item.setdefault(k, Counter())[finding] += 1
    return dict(pins=PINS, positions=POSITIONS, prefix_rows_checked=n,
                references_available=sum(bool(v) for v in refs.values()), retrospective=retro,
                owner=dict(advisory=previous['advisory'], runs=OWNER,
                           timeline='https://tanstack.com/blog/npm-supply-chain-compromise-postmortem#timeline'),
                job_attempts={str(k): [j['run'], j['attempt']] for k, j in jobs.items()},
                initial_and_updates=comparisons, snapshot=branch)


if __name__ == '__main__':
    result = audit()
    content = json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n'
    check(sys.argv[1:] in ([], ['--write']))
    if sys.argv[1:]:
        with OUT.open('x', encoding='utf-8', newline='\n') as f:
            f.write(content)
    check(OUT.read_text(encoding='utf-8') == content)
    print(result['prefix_rows_checked'], digest(OUT.name))
