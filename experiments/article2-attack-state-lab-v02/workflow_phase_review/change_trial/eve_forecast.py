"""One prospective binary endpoint, three frozen probability forecasts."""
import argparse
from collections import defaultdict
from fractions import Fraction
from pathlib import Path
from random import Random

from . import eve_effect as e, eve_effect_score as audit, run
from ..evaluate import require

TRAIN = Path(__file__).with_name('eve_effect_measured')
PLAN = '1a1dc6cee476528ed14a45d3fa957ba38fb8af4c'
METHODS = ('overall', 'policy', 'policy_and_estimate')


def schedule():
    rng = Random(211858)
    for block in (1, 2):
        pairs = []
        for condition in e.CONDITIONS + (('future', 'switch') if block == 2 else ()):
            for resource in e.trial.RESOURCES:
                exercise = rng.randrange(2)
                pairs.extend((block, condition, resource, exercise, policy) for policy in e.POLICIES)
        rng.shuffle(pairs)
        yield from pairs


def state(policy, phase, late):
    return policy, 'late' if late else phase or 'unknown'


def fit(labels):
    cells = defaultdict(list)
    for policy, value, outcome in labels:
        for key in ((), (policy,), (policy, value)):
            cells[key].append(int(outcome))
    return {key: Fraction(sum(y) + 1, len(y) + 2) for key, y in cells.items()}


class Forecast:
    PLAN = PLAN
    schedule = staticmethod(schedule)

    def __init__(self):
        require(run.encode(audit.score(TRAIN)) == (TRAIN / 'summary.json').read_bytes(), 'invalid training data')
        rows = audit.lines(TRAIN / 'raw.jsonl')
        _, complete = audit.verify_effect(TRAIN, rows)
        self.train_tasks = {row['task'] for row in rows}
        self.train_sessions = {row['session'] for row in rows}
        self.model = fit([(*state(row['policy'], row['result'][e.selected(row['policy'])]['phase'], e.late(row)),
                           complete[row['operation']] is not None) for row in rows])

    def predict(self, policy, phase, late):
        key = state(policy, phase, late)
        base = self.model[(policy,)]
        return dict(overall=str(self.model[()]), policy=str(base), policy_and_estimate=str(self.model.get(key, base)))


def metrics(samples):
    require(bool(samples), 'missing forecast')
    groups = defaultdict(list)
    squared = Fraction()
    for probability, y in samples:
        p = Fraction(probability)
        require(0 <= p <= 1 and type(y) is bool, 'invalid forecast or outcome')
        groups[p].append(y)
        squared += (p - int(y)) ** 2
    n = len(samples)
    gap = sum(abs(p * len(ys) - sum(ys)) for p, ys in groups.items())
    return dict(n=n, completed=sum(y for _, y in samples), brier=str(squared / n), gap=str(gap / n),
                groups=[dict(p=str(p), k=sum(ys), n=len(ys)) for p, ys in sorted(groups.items())])


def score(folder):
    model = Forecast()
    rows = audit.lines(folder / 'raw.jsonl')
    require(model.train_tasks.isdisjoint(row['task'] for row in rows)
            and model.train_sessions.isdisjoint(row['session'] for row in rows), 'train/test ID overlap')
    routes, complete = audit.verify_effect(folder, rows)
    audit.check_lookups(folder, rows)
    audit.validate(rows, audit.lines(folder / 'frozen.jsonl'), forecast=model)
    result = {}
    for block in (1, 2):
        arm = [row for row in rows if row['block'] == block]
        table = {}
        for policy in ('all', *e.POLICIES):
            data = [r for r in arm if policy == 'all' or r['policy'] == policy]
            table[policy] = {method: metrics([(r['predictions'][method], complete[r['operation']] is not None)
                                              for r in data]) for method in METHODS}
        result[str(block)] = table
    logs = sorted(folder.glob('*.jsonl'))
    require(len(logs) == 20, 'expected twenty raw logs')
    return dict(plan=PLAN, training=run.digest((TRAIN / 'summary.json').read_bytes()),
                sha256={p.name: run.digest(p.read_bytes()) for p in logs},
                model={'/'.join(k) or 'all': str(p) for k, p in sorted(model.model.items())},
                transfers=sum(map(len, routes.values())), predictions=len(rows),
                time_to_forecast=audit.eve_score.times(r['forecast_ns'] - r['start_ns'] for r in rows),
                results=result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.folder)
    output = args.folder / 'summary.json'
    if args.verify:
        require(run.encode(result) == output.read_bytes(), 'archived summary mismatch')
    else:
        with output.open('xb') as f:
            f.write(run.encode(result))
    for block, table in result['results'].items():
        print(block, [(method, value['brier'], value['gap']) for method, value in table['all'].items()])
