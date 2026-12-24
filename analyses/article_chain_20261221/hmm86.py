"""Retrospective teaching baseline on the pinned r05/r06 aggregate records.

Six supervised states, independent Poisson counts and a causal forward filter.
No smoothing with later observations, action selection or receipt timing.
"""
from bisect import bisect_left
import json
from pathlib import Path
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from archive_transition_diagnostic_r08b import ARCHIVES
from phase_observations import SYMBOLS
from phase_replay.order_check import match
from phase_replay.order_fit import SOURCES, counts, rank, sha, write
from phase_replay.replay import GRID, PROFILES, check, metrics, runs, stream, targets, threadpool_limits
from phase_replay.transitions import summarize

METHODS = ('hmm', 'independent')
N = 6


def windows(events, grid=GRID):
    """Same half-open arrival intervals and symbol ordering as replay.stream."""
    x = np.zeros((len(grid), len(SYMBOLS)), dtype=np.int64)
    start = 0
    for i, end in enumerate(grid):
        stop = bisect_left(events, (end,), lo=start)
        x[i] = np.bincount([j for _, j in events[start:stop]], minlength=len(SYMBOLS))
        start = stop
    return x


def observe(record):
    check(all(record['source_status'][s] == 'available' for s in SOURCES), 'missing source')
    return windows(stream(record))


def fit(sequences):
    """Fit on labelled *runs*. No pair is formed across two runs."""
    total = np.zeros(N, dtype=np.int64)
    starts = np.zeros_like(total)
    transitions = np.zeros((N, N), dtype=np.int64)
    mass = np.zeros((N, len(SYMBOLS)), dtype=np.int64)
    for x, y in sequences:
        check(len(y) > 0 and x.shape == (len(y), len(SYMBOLS)) and
              np.all((0 <= y) & (y < N)), 'invalid training run')
        starts[y[0]] += 1
        total += np.bincount(y, minlength=N)
        np.add.at(transitions, (y[:-1], y[1:]), 1)
        np.add.at(mass, y, x)
    check(starts.sum() and transitions.sum() == total.sum()-starts.sum(), 'run boundaries')
    return dict(class_counts=total.tolist(), start_counts=starts.tolist(),
                transition_counts=transitions.tolist(), symbol_totals=mass.tolist(),
                rates=((mass+1)/(total[:, None]+1)).tolist(),
                transition=((transitions+1)/(transitions.sum(1, keepdims=True)+N)).tolist(),
                independent_prior=((total+1)/(total.sum()+N)).tolist(),
                empirical_initial_unused=((starts+1)/(starts.sum()+N)).tolist(),
                hmm_initial_uniform=[1/N]*N)


def probabilities(x, model, method):
    """Log factorials cancel in normalization. A fresh call starts a new run."""
    check(method in METHODS, 'unknown method')
    rates = np.asarray(model['rates'])
    emissions = x @ np.log(rates).T - rates.sum(1)
    prior = np.asarray(model['hmm_initial_uniform' if method == 'hmm' else 'independent_prior'])
    transition = np.asarray(model['transition'])
    p = np.empty_like(emissions)
    for i, ll in enumerate(emissions):
        z = ll + np.log(prior)
        weights = np.exp(z-z.max())
        p[i] = weights/weights.sum()
        if method == 'hmm':
            prior = p[i] @ transition
    return p


def calls(p, available, threshold):
    # Forced choice is a diagnostic only, including empty windows.
    best = p.argmax(1)
    return best if threshold is None else np.where(available & (p.max(1) >= threshold), best, N)


def infer(record, model):
    x = observe(record)
    return dict(available=x.any(1), p={m: probabilities(x, model, m) for m in METHODS})


def select(records, model):
    # The independent labels and S0 flags enter only the validation scorer.
    predicted = [infer(r, model) for r in records]
    available = np.concatenate([row['available'] for row in predicted])
    y = np.array([q for r in records for q, _ in targets(r, GRID)])
    normal = np.repeat([r['scenario'] == 0 for r in records], len(GRID))
    check(normal.any() and set(y) == set(range(N)), 'incomplete validation')
    selected = {}
    for m in METHODS:
        p = np.concatenate([row['p'][m] for row in predicted])
        options = [dict(counts(y, calls(p, available, k/100), normal), threshold=k/100)
                   for k in range(50, 100)]
        selected[m] = max(options, key=rank)
    return selected


def evaluate(records, model, selected):
    rows = []
    empty = 0
    for r in records:
        prediction = infer(r, model)
        available = prediction['available']
        empty += int((~available).sum())
        pred = {}
        for m, p in prediction['p'].items():
            pred[m+'_max'] = (calls(p, available, None), p)
            pred[m] = (calls(p, available, selected[m]['threshold']), p)
        y, changes = zip(*targets(r, GRID))
        rows.append(dict(y=y, changes=changes, pred=pred, normal=r['scenario'] == 0))
    check(all(set(row['y']) == {0} for row in rows if row['normal']), 'S0 label')
    results = {}
    for m in rows[0]['pred']:
        negatives = [r['pred'][m][0] for r in rows if r['normal']]
        neg = np.concatenate(negatives)
        false = (neg > 0) & (neg < N)
        normal = dict(n=len(neg), false_active=int(false.sum()), unknown=int((neg == N).sum()),
                      runs=len(negatives), runs_with_false_active=int(false.reshape(-1,len(GRID)).any(1).sum()))
        summary = metrics(rows, m)
        shifts = summarize([(r['truth'], GRID, row['pred'][m][0]) for r, row in zip(records, rows)])
        check(shifts['unknown_calls'] == summary['ambiguous'], 'answer counts')
        results[m] = dict(all=summary, S0=normal, transitions=shifts)
    return dict(runs=len(records), empty=empty, methods=results)


def replay(root):
    development = runs(root, 'r05')
    train, valid, test = [[r for r in development if r['split'] == s]
                          for s in ('train', 'validation', 'test')]
    check(len(train) == len(valid) == len(test) == 36 and
          len({r['family'] for r in development}) ==
          sum(len({r['family'] for r in part}) for part in (train, valid, test)), 'development split')
    model = fit((observe(r), np.array([q for q, _ in targets(r, GRID)])) for r in train)
    thresholds = select(valid, model)
    plan = dict(archives={k: ARCHIVES[k][1] for k in ('r05', 'r06')},
                symbols_sha256=sha(LAB/'phase_observations.py'), symbol_count=len(SYMBOLS),
                train_r05=len(train), validation_r05=len(valid), grid_ms=200,
                scope='whole run', timing='window boundary only, no receipt',
                hmm='uniform reset each run; fitted start frequencies are descriptive only',
                independent='fixed smoothed class shares from training',
                selection='order_fit.rank on validation, 0.50 to 0.99 in 0.01 steps',
                unknown='all six phases if empty or below threshold; _max always forces one',
                calibration='all posterior vectors, 10-bin ECE, Brier and clipped log loss')
    result = dict(protocol=plan, model=model, validation=thresholds,
                  r05=evaluate(test, model, thresholds))
    held = runs(root, 'r06')
    for profile in PROFILES:
        group = [r for r in held if r['profile'] == profile]
        check(len(group) == 72, 'unexpected profile size')
        result[profile] = evaluate(group, model, thresholds)
    return result


if __name__ == '__main__':
    check(len(sys.argv) in (2, 3), 'expected archive directory [new result file]')
    with threadpool_limits(limits=1):
        output = replay(Path(sys.argv[1]))
    if len(sys.argv) == 3:
        write(Path(sys.argv[2]), output)
    else:
        match(output, json.loads((HERE/'hmm86.json').read_bytes()))
    for profile in ('r05', *PROFILES):
        for name, row in output[profile]['methods'].items():
            a = row['all']
            print(profile, name, a['correct'], a['excluded'], a['ambiguous'],
                  round(a['macro_f1'], 5), round(a['ece'], 5), row['S0']['false_active'],
                  row['transitions']['hits_250ms'])
