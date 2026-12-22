"""Post-hoc transfer of frequency forecasts. No labels from the second run during prediction."""
import argparse
from collections import Counter, defaultdict
from fractions import Fraction
import json
from pathlib import Path

if __package__:
    from . import verify as t
else:
    import verify as t

PHASES = t.PHASES
UNIFORM = (Fraction(1, 3),) * 3


def pattern(triple):
    """Use only the equality structure of grant and two observed operands."""
    names = {}
    code = []
    for frame in triple:
        audit = frame['audit']['reply']
        fields = frame['source']['reply']['grant'], audit['key'] - 11, audit['value'] - 21
        code.append(''.join(str(names.setdefault(x, len(names))) for x in fields))
    return '-'.join(code)


def groups(rows):
    t.require(len(rows) == t.v.N * 3, 'expected one triple per operation')
    return [rows[k:k+3] for k in range(0, len(rows), 3)]


def empirical(count):
    return tuple(Fraction(count[k], count.total()) for k in PHASES)


def distance(a, b):
    return sum((x-y)**2 for x, y in zip(a, b, strict=True))


def score(records):
    """Multiclass Brier, partitioned by *exactly* identical forecasts."""
    joint = defaultdict(Counter)
    loss = Fraction(0)
    impossible = 0
    for forecast, phase in records:
        joint[forecast][phase] += 1
        loss += distance(forecast, tuple(int(k == phase) for k in PHASES))
        impossible += forecast[PHASES.index(phase)] == 0
    n = len(records)
    reliability = sum(c.total()*distance(q, empirical(c)) for q, c in joint.items())
    noise = sum(c.total()*(1-sum(x*x for x in empirical(c))) for c in joint.values())
    t.require(loss == reliability + noise, 'Brier decomposition mismatch')
    return dict(n=n, brier=str(loss/n), calibration_component=str(reliability/n),
                within_group=str(noise/n), zero_mass_observed=impossible,
                forecasts=[dict(p=list(map(str, q)), observed=[c[k] for k in PHASES])
                           for q, c in sorted(joint.items())])


def joint_limit(counts):
    """Same deterministic map for both archives. Keep the six budgets separate."""
    series = ('first', 'second')
    totals = [[sum(row[s][i] for row in counts.values()) for i in range(3)] for s in series]
    limits = [[n // 20 for n in group] for group in totals]
    required = [[(4*n+4)//5 for n in group] for group in totals]
    worst = {}
    unrestricted = 0
    for key, row in counts.items():
        # If even one wrong-label count exceeds its entire budget then this
        # singleton is impossible, whatever happens on all the other patterns.
        worst[key] = {}
        for i, phase in enumerate(PHASES):
            errors = [(row[s][j], limits[k][j]) for k, s in enumerate(series)
                      for j in range(3) if j != i]
            t.require(any(x > cap for x, cap in errors),
                      'singleton may be feasible, need a joint optimization')
            worst[key][phase] = max(x for x, _ in errors)
        unrestricted += max(map(sum, zip(row['first'], row['second'], strict=True)))
    # Giving the full set everywhere attains zero exclusions, hence the maximum
    # number of correct singleton predictions under these limits is exactly zero.
    return dict(order=list(series), totals=totals, maximum_exclusions=limits,
                required_correct=required, worst_exclusion_for_each_singleton=worst,
                minimum_worst_exclusion=min(min(w.values()) for w in worst.values()),
                best_correct_with_caps=0, best_correct_without_caps=unrestricted)


def report():
    training = defaultdict(Counter)
    for row in groups(t.v.frames()):
        training[pattern(row)][row[0]['truth']['phase']] += 1
    model = {k: empirical(c) for k, c in training.items()}

    # Remove the label iterator. Only grant, key and value enter pattern().
    streams, frozen = t._sealed(t.ROOT, t.INDEX)
    del streams['truth']
    observed = groups(t._reconcile(streams, frozen))
    forecasts = tuple((k, model.get(k, UNIFORM)) for k in map(pattern, observed))
    # Re-open and fully verify both the pairing and reference after forecasts are fixed.
    target = groups(t.frames())
    outcome = defaultdict(Counter)
    runs = defaultdict(list)
    for i, ((key, q), row) in enumerate(zip(forecasts, target, strict=True)):
        t.require(pattern(row) == key and observed[i][0]['pred'] == row[0]['pred'],
                  'changed pairing')
        block = t.BLOCKS[i//324]
        phase = row[0]['truth']['phase']
        outcome[key][phase] += 1
        for partition in ('all', 'changed' if block in t.CHANGED else 'retained', block):
            runs[partition].append((q, phase))
    counts = {k: dict(first=[training[k][p] for p in PHASES],
                      second=[outcome[k][p] for p in PHASES])
              for k in sorted(set(training) | set(outcome))}
    return dict(first=t.v.INDEX, second=t.INDEX, order=list(PHASES), patterns=counts,
                joint_limit=joint_limit(counts),
                unseen=sum(k not in model for k, _ in forecasts),
                scope='Post-hoc offline synthetic roles only. Unseen patterns use uniform forecasts.',
                results={key: dict(first_frequency=score(rows),
                                   uniform=score([(UNIFORM, phase) for _, phase in rows]))
                         for key, rows in runs.items()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = report()
    if args.verify:
        t.require(t.same(result, t.parse(Path(__file__).with_suffix('.json').read_bytes())),
                  'changed reliability report')
        print('OK 1944 post-hoc forecasts and exact Brier decompositions')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
