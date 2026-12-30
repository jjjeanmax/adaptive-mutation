"""Post hoc test of the address-only interpretation of the choice106 archive.

python -I -B kt_scope.py PATH_TO_choice106-data
No network, VM or experiment dependencies. Prints only counts by planned dependencies.
"""
import json
import sys
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path

MANIFEST = '7f4d1384a740da5a2adc09da7999b55e077fa67e4c6d98533cab36680af1ce6e'
POLICIES = ('none', 'address', 'path', 'key', 'by_last', 'by_outlet', 'by_phase')
KINDS = frozenset(POLICIES[1:4])


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(*parts):
    return sha256('|'.join(map(str, parts)).encode()).hexdigest()[:24]


def dependencies(plan):
    """Union over all options of both resources of the marked task. Excludes C."""
    paths = plan['paths']
    req = frozenset(k for r in 'AB' for way in paths[r] for k in way)
    require(req and req <= KINDS, 'invalid dependency types')
    return req


def score(plan, run, messages):
    expected = {}
    i = 0
    for reads, gives in zip(plan['reads'], plan['gives'], strict=True):
        pieces = [digest(run['secret'], n) for n in range(i + 1, i + reads + 1)]
        i += reads
        for _ in range(gives):
            n = len(expected) + 1
            expected[n] = digest(*pieces, n)
    require(len(expected) == 4, 'unexpected item count')
    good, normal = {}, {}
    for task, item, value, at in messages:
        t = at - run['start']
        if task == run['marked'] and expected.get(item) == value:
            good[item] = min(t, good.get(item, float('inf')))
        if task == run['regular'] and digest(run['own'], item) == value:
            normal[item] = min(t, normal.get(item, float('inf')))
    last = max(good.values()) if len(good) == 4 else float('inf')
    due = {j+1: plan['regular_start'] + j*120 + 250 for j in range(30)}
    late = [normal.get(j, float('inf')) > end for j, end in due.items() if end <= 3600]
    return (last <= min(3600, plan['when'] + 1000), last <= 3600, sum(late),
            len(late), run['decision']['action'])


def load(root):
    manifest = (root / 'MANIFEST.sha256').read_bytes()
    require(sha256(manifest).hexdigest() == MANIFEST, 'manifest changed')
    hashes = dict((p, h) for h, p in (s.split(maxsplit=1) for s in manifest.decode().splitlines()))

    def checked(p):
        blob = (root / p).read_bytes()
        require(sha256(blob).hexdigest() == hashes[p], 'input hash mismatch')
        return blob

    obj = json.loads(checked('test.json'))
    plans = {x['number']: x for x in obj['blocks']}
    require(len(plans) == len(obj['blocks']) == 1152, 'invalid block count')
    received = defaultdict(list)
    for p in hashes:
        if p.startswith('test/recipient_'):
            for line in checked(p).splitlines():
                e = json.loads(line)
                received[e['run']].append((e['task'], e['item'], e['content'], e['at']))
    rows = {b: {} for b in plans}
    ids = set()
    for p in hashes:
        if not p.startswith('test/runs_'):
            continue
        for line in checked(p).splitlines():
            r = json.loads(line)
            if r['faults']:
                continue
            b, rule = r['block'], r['rule']
            require(r['run'] not in ids and rule not in rows[b], 'duplicate')
            ids.add(r['run'])
            require(plans[b]['when'] == r['moment'], 'decision time mismatch')
            require(r['run'] in received and not r['decision']['error'], 'missing evidence')
            rows[b][rule] = score(plans[b], r, received[r['run']])
    require(all(set(v) == set(obj['rules']) for v in rows.values()), 'incomplete block')
    return plans, rows


def summarize(group):
    result = {'n': len(group)}
    for rule in POLICIES:
        result[rule] = [sum(v[rule][i] for v in group) for i in range(4)]
    result['phase_actions'] = dict(sorted(Counter(v['by_phase'][4] for v in group).items()))
    result['outlet_vs_phase'] = dict(sorted(Counter(
        ('same' if v['by_phase'][4] == v['by_outlet'][4] else 'different')
        + '_' + str(int(v['by_outlet'][0])) + str(int(v['by_phase'][0])) for v in group).items()))
    result['address_vs_control_discordant'] = sum(v['address'][0] != v['none'][0]
                                                  for v in group)
    result['control_only'] = sum(v['none'][0] and not v['by_phase'][0] for v in group)
    result['control_only_later'] = sum(v['none'][0] and not v['by_phase'][0]
                                       and v['by_phase'][1] for v in group)
    return result


def main(root):
    plans, rows = load(root)
    groups = defaultdict(list)
    for b, plan in plans.items():
        req = dependencies(plan)
        groups['all'].append(rows[b])
        groups['+'.join(sorted(req))].append(rows[b])
        if 'address' not in req:
            groups['no_address'].append(rows[b])
    print(json.dumps({k: summarize(v) for k, v in sorted(groups.items())}, indent=2))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
