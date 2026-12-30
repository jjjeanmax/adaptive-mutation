"""Additional descriptive analysis on choice106. Never feed future events to a rule."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from kt_pairs355 import source
from kt_scope import require, KINDS


def needs(journal, plan, t):
    latest = {}
    sequence = []
    previous = -float('inf')
    for e in journal:
        clock, r = e['at'], e['resource']
        require(clock >= previous and r in 'AB', 'invalid control journal')
        previous = clock
        if e['what'] == 'acquire':
            require(e['ok'], 'failed lookup')
            latest[r] = clock
            if clock > t:
                sequence.append(set())
        else:
            require(e['what'] == 'use' and r in latest, 'unknown use')
            kinds = set(plan['paths'][r][e['way']])
            require(kinds == set(e['versions'][0]) and len(e['versions']) == 1, 'inconsistent path')
            if clock > t:
                sequence.append(kinds if latest[r] <= t else set())
    return {k: next(('first' if i == 0 else 'later' for i, s in enumerate(sequence) if k in s),
                    'unused') for k in KINDS}


def count(items):
    return dict(n=len(items), control=sum(a[0] for a, _ in items),
                changed=sum(b[0] for _, b in items),
                delayed=sum(a[0] and not b[0] for a, b in items),
                reverse=sum(not a[0] and b[0] for a, b in items),
                later=sum(a[0] and not b[0] and b[1] for a, b in items),
                regular_late=sum(b[2] for _, b in items),
                regular_n=sum(b[3] for _, b in items))


def evaluate(root):
    controls = {}
    plans, rows = source(root, controls)
    require(set(controls) == set(plans), 'control coverage')
    baseline = {}
    for edge in ('sent', 'decision'):
        classes = {b: needs(trace, plans[b], sent if edge == 'sent' else plans[b]['when'])
                   for b, (trace, sent) in controls.items()}
        domains = ('first', 'later', 'unused')
        baseline[edge] = {d: count([(v['none'], v[k]) for b, v in rows.items()
                                    for k in KINDS if classes[b][k] == d]) for d in domains}
        if edge == 'sent':
            expected = classes
    policy = {}
    for rule in ('by_phase', 'by_outlet', 'by_last'):
        policy[rule] = {d: count([(v['none'], v[rule]) for b, v in rows.items()
                                  if expected[b][v[rule][4]] == d]) for d in domains}
    detail = {}
    for x in domains:
        for y in domains:
            part = [v for b, v in rows.items() if expected[b][v['by_outlet'][4]] == x
                    and expected[b][v['by_phase'][4]] == y]
            # Both arms have a real recorded outcome in each of these blocks.
            detail[x+'_'+y] = dict(n=len(part),
                direct=sum(v['by_outlet'][0] for v in part), phase=sum(v['by_phase'][0] for v in part),
                direct_only=sum(v['by_outlet'][0] and not v['by_phase'][0] for v in part),
                phase_only=sum(v['by_phase'][0] and not v['by_outlet'][0] for v in part),
                different=sum(v['by_outlet'][4] != v['by_phase'][4] for v in part))
    require(sum(c['n'] for c in detail.values()) == 1152, 'missing pairs')
    return dict(classification=baseline, rules=policy, direct_and_phase=detail)


if __name__ == '__main__':
    data = evaluate(Path(sys.argv[1]))
    path = HERE / 'kt_use355.json'
    if sys.argv[2:] == ['--record']:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(data, indent=2, sort_keys=True)+'\n')
    else:
        require(not sys.argv[2:] and json.loads(path.read_bytes()) == data, 'wrong aggregate')
    print(data['classification'])
    print(data['direct_and_phase'])
