"""Empirical deterministic release limits on two disjoint EVE experiments."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from workflow_phase_review.change_trial import eve_serial as series, eve_serial_score as audit, eve_neighbor_score
from workflow_phase_review.evaluate import require

STORE = audit.ROOT.with_name('eve_neighbor_measured')
PIN = '8c7b5d399e2d62a865ee9da175c87cdb98e008ac2d83f8dd34dd679e75670527'


def bounds(groups, *, exhaustive=False):
    """Only whole cells can be admitted. Distinct resource/size patterns are separate cells."""
    pairs = [(r[True], r[False]) for r in groups.values()]
    clean, cost = map(sum, zip(*pairs))
    best = [0] * (cost + 1)
    for service, exposure in pairs:
        for i in range(cost, exposure - 1, -1):
            best[i] = max(best[i], best[i-exposure]+service)
    # Independent check at zero exposure, also valid for large partitions.
    require(best[0] == sum(s for s, e in pairs if not e), 'zero-risk identity failed')
    if exhaustive:
        relevant = [(s, e) for s, e in pairs if s]
        require(len(relevant) <= 16, 'too many subsets')
        check = [0] * (cost+1)
        for mask in product((False, True), repeat=len(relevant)):
            admitted = [row for row, take in zip(relevant, mask) if take]
            s = sum(x for x, _ in admitted)
            e = sum(y for _, y in admitted)
            check[e] = max(check[e], s)
        require(best == [max(check[:i+1]) for i in range(cost+1)], 'enumeration disagrees')
    return dict(ordinary=clean, restricted=cost, patterns=len(groups),
                table=[dict(max_exposure=i, max_served=x)
                       for i, x in enumerate(best) if not i or x != best[i-1]])


def serial(docs):
    report = audit.score(*docs)
    ticks = docs[-1]
    groups = defaultdict(Counter)
    ids = set()
    outcomes = defaultdict(Counter)
    signatures = set()
    for i, (case, a, b) in enumerate(series.schedule()):
        if case not in ('healthy', 'common'):
            continue
        for lane, truth in enumerate((b, a)):
            first, next_ = [ticks[6*i+lane+k]['decisions']['serial']['row'] for k in (0, 2)]
            key = first['task_id']
            require(key == next_['task_id'] and key not in ids, 'duplicate or mismatched task')
            ids.add(key)
            x, y = first['phases'][0], next_['phases'][0]
            pattern = x, y, tuple(sorted(next_['work_at_snapshot'].items()))
            groups[pattern][truth == 'q0'] += 1
            signatures.add((x, y))
            for rule, release in [('any', True), ('current_q0', y == 'q0'),
                                  ('change_to_q0', y == 'q0' and x != y), ('none', False)]:
                outcomes[rule]['served' if truth == 'q0' else 'exposed'] += int(release)
    require(report['exploratory_conflicts']['patterns'] == len(groups), 'pattern mismatch')
    return dict(limits=bounds(groups, exhaustive=True), rules=dict(outcomes),
                phase_pairs=len(signatures), empirical=dict(sessions=len(ids)//2, tasks=len(ids)))


def store():
    raw = (STORE / 'summary.json').read_bytes()
    require(sha256(raw).hexdigest() == PIN, 'unexpected storage reference')
    data = eve_neighbor_score.score(STORE)
    require(data == json.loads(raw), 'storage replay mismatch')
    limits = {}
    for name, partition in data['collisions'].items():
        cells = {tuple(c['values']): {True: c['counted'], False: c['saved']} for c in partition['support']}
        require(len(cells) == len(partition['support']), 'overlapping partition')
        limits[name] = bounds(cells, exhaustive=len(cells) <= 16)
    return dict(limits=limits, measured_policies={k: dict(served=g['all']['tally_complete'],
                exposed=g['all']['any_stored']) for k, g in data['policies'].items()})


if __name__ == '__main__':
    data = dict(serial=serial(audit.load()), storage=store())
    if sys.argv[1:] == ['--verify']:
        require(data == json.loads((HERE/'serial_limits.json').read_bytes()), 'changed results')
        print('serial and storage limits reproduced')
    else:
        print(json.dumps(data, sort_keys=True, indent=2))
