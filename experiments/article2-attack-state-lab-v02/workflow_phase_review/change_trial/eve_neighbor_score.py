"""Paired policy outcomes in the deployment and prospective correctness on controls."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from . import eve_neighbor as n, eve_purpose_score as s
from .run import digest, encode, require
from ..task_purpose import METHODS, adjacent


def retrospective(folder):
    """Rebuild the development-set estimate with only evidence available at its original tick."""
    rows = s.read(folder / 'raw.jsonl')
    truth = s.audit(folder, rows)
    s.validate(rows, s.read(folder / 'frozen.jsonl'))
    for i in range(0, len(rows), 2):
        pair = rows[i:i+2]
        for lane, row in enumerate(pair):
            current = []
            for j, r in enumerate(pair):
                record, probe = s.p.observed([x['reservation'] for x in pair], j, r['condition'], r['probe'])
                current.append(s.p.judge(r['request'], record, probe, r['challenge'], r['start_ns'],
                                         r['admitted_ns'], r['asked_ns'], r['available_ns'], row['tick_ns']))
            row['decision']['methods']['adjacent'] = adjacent(current[lane], current[1-lane])
    control = [r for r in rows if r['policy'] == 'control']
    # The new method was not timed on the development archive.
    counts = Counter(dict(correct=0, wrong=0, unknown=0))
    for row in control:
        actual = truth[row['request']['operation']]
        require(actual['parts'] == 3, 'missing development outcome')
        value = row['decision']['methods']['adjacent']['use']
        match = (value == 'retain') == actual['stored']
        counts['unknown' if value is None else 'correct' if match else 'wrong'] += 1
    return dict(counts)


def collisions(controls, truth):
    """Post hoc limits for projections of usable evidence, ignoring design labels."""
    partitions = {key: defaultdict(Counter) for key in ('resource', 'declaration', 'own', 'own_and_neighbor')}
    by_session = defaultdict(list)
    for row in controls:
        by_session[row['request']['session']].append(row)
    for row in controls:
        pair = by_session[row['request']['session']]
        ref = truth[row['request']['operation']]
        if ref['parts'] != 3:
            continue
        own = row['decision']['methods']
        key = (row['request']['resource'],)
        partitions['resource'][key][ref['stored']] += 1
        key += (own['declaration']['use'],)
        partitions['declaration'][key][ref['stored']] += 1
        key += (own['allocation']['use'],)
        partitions['own'][key][ref['stored']] += 1
        if len(pair) == 2:
            neighbor = pair[1-row['lane']]
            # Evaluate the neighboring input at THIS job's decision time.
            second = s.p.judge(*n.observation(neighbor), row['tick_ns'])['methods']
            key += (second['declaration']['use'], second['allocation']['use'])
        partitions['own_and_neighbor'][key][ref['stored']] += 1
    result = {}
    for name, cells in partitions.items():
        result[name] = dict(groups=len(cells), max_correct=sum(max(c.values()) for c in cells.values()),
                            mixed_rows=sum(sum(c.values()) for c in cells.values() if len(c) == 2),
                            support=[dict(values=list(k), saved=v[True], counted=v[False]) for k,v in cells.items()])
    return result


def score(folder):
    rows = s.read(folder / 'raw.jsonl')
    truth = s.audit(folder, rows, sizes=[n.GROUPS[g] for g,*_ in n.schedule()])
    s.validate(rows, s.read(folder / 'frozen.jsonl'), design=n)
    controls = [r for r in rows if r['policy'] == 'control']
    methods = (*METHODS, 'adjacent')

    def breakdown(data, measure):
        return dict(all=measure(data),
                    by_group={g: measure([r for r in data if r['block']==g]) for g in n.GROUPS},
                    by_case={c: measure([r for r in data if r['condition']==c]) for c in n.CASES},
                    by_stratum={g+'/'+c: measure([r for r in data if r['block']==g and r['condition']==c])
                                for g in n.GROUPS for c in n.CASES})

    # Each policy runs independently; pair by design factors, not ephemeral operation ids.
    grouped = {}
    for r in rows:
        key = (r['block'], r['condition'], r['request']['resource'])
        group = grouped.setdefault(key, {})
        group.setdefault(r['policy'], []).append(r)
    differences = []
    for key, arms in grouped.items():
        a, b = [s.effects(arms[name], truth) for name in ('agreement', 'adjacent')]
        differences.append(dict(group=key[0], condition=key[1], resource=key[2],
                                tally=b['tally_complete']-a['tally_complete'],
                                stored=b['any_stored']-a['any_stored']))
    duration = [r['received_ns']-r['start_ns'] for r in rows]
    files = sorted(folder.glob('*.jsonl'))
    require(len(files) == 8, 'expected eight logs')
    return dict(plan=n.PLAN, sha256={f.name:digest(f.read_bytes()) for f in files},
                duration_ns=dict(minimum=min(duration), median=median(duration), maximum=max(duration)),
                collisions=collisions(controls, truth),
                observed_control=breakdown(controls, lambda rs: {
                    m: s.compare(rs, truth, m, actual=True) for m in methods}),
                policies={k: breakdown([r for r in rows if r['policy']==k], lambda rs: s.effects(rs, truth))
                          for k in n.POLICIES}, differences=differences)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.folder)
    output = args.folder / 'summary.json'
    if args.verify:
        require(encode(result) == output.read_bytes(), 'archived summary mismatch')
    else:
        with output.open('xb') as f:
            f.write(encode(result))
    print(result['duration_ns'])
    print(result['observed_control']['all'])
    print({k:v['all'] for k,v in result['policies'].items()})
