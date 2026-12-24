"""Offline, non-interactive replay of pinned historical telemetry only."""
from bisect import bisect_left
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import numpy as np
from threadpoolctl import threadpool_limits

from archive_transition_diagnostic_r08b import ARCHIVES, label_at_end
from phase_observations import FEATURES, COUNTS, ObservationStream, observe
from state_estimator import CalibratedStateEstimator, SupervisedStateEstimator

GRID = [i * .2 for i in range(1, 121)]
PROFILES = ('nominal', 'higher_legit', 'slower_agent')


def check(ok, message):
    if not ok:
        raise ValueError(message)


def runs(root, key):
    filename, expected = ARCHIVES[key]
    path = root / filename
    check(hashlib.sha256(path.read_bytes()).hexdigest() == expected, 'archive digest')
    records = []
    with tarfile.open(path, 'r:gz') as archive:
        for member in archive:
            if member.isfile() and '/runs/' in member.name and member.name.endswith('.json'):
                records.append(json.load(archive.extractfile(member)))
    check(len(records) == len(set(r['run_id'] for r in records)) ==
          (108 if key == 'r05' else 216), 'run population')
    return sorted(records, key=lambda x: x['run_id'])


def stream(record):
    return sorted(map(observe, record['events']), key=lambda pair: pair[0])


def project(events, ends):
    # The observer accepts only arrival timestamps and anonymous symbols.
    state = ObservationStream()
    prev = 0
    for end in ends:
        stop = bisect_left(events, (end,), lo=prev)
        yield state.cut(('archive', 'aggregate'), end, events[prev:stop])
        prev = stop


def targets(record, ends):
    truth = sorted(record['truth'], key=lambda x: x['time_s'])
    transitions = [b['time_s'] for a, b in zip(truth, truth[1:]) if b['state'] != a['state']]
    start = 0.
    for end in ends:
        q = label_at_end(truth, end)
        check(type(q) is int, 'missing label')
        yield q, any(start <= t < end for t in transitions)
        start = end


def labelled(record, events):
    for (q, _), (counts, x, _) in zip(targets(record, GRID), project(events, GRID)):
        tag = dict(family=record['family'], state_label=q)
        yield (tag, counts), (tag, x)


def train(records):
    rng = random.Random(817)
    splits = {s: [r for r in records if r['split'] == s] for s in ('train', 'validation', 'test')}
    check(all(len(rows) == 36 for rows in splits.values()), 'split sizes')
    check(len({r['family'] for r in records}) ==
          sum(len({r['family'] for r in runs}) for runs in splits.values()), 'shared family')
    background = [(r['family'], stream(r)) for r in splits['train'] if r['scenario'] == 0]
    raw, relative, extra, calibration = [], [], [], []
    for r in splits['train']:
        events = stream(r)
        for count, values in labelled(r, events):
            raw.append(count)
            relative.append(values)
        for _ in range(3):
            add = rng.choice([e for family, e in background if family != r['family']])
            keep, noise = rng.uniform(.50, 1.), rng.uniform(0., 1.)
            merged = ([e for e in events if rng.random() < keep] +
                      [e for e in add if rng.random() < noise])
            merged.sort(key=lambda pair: pair[0])
            extra.extend(row for _, row in labelled(r, merged))
    for r in splits['validation']:
        calibration.extend(row for _, row in labelled(r, stream(r)))
    models = dict(counts=SupervisedStateEstimator(COUNTS, C=.25).fit(raw),
                  shares=SupervisedStateEstimator(FEATURES, C=.25).fit(relative),
                  model=CalibratedStateEstimator(FEATURES).fit(relative + extra).calibrate(calibration))
    return models, splits['test'], dict(train=len(raw), extra=len(extra), validation=len(calibration))


def outputs(models, r, saved):
    # Grid from the archive is checked against the fixed grid before projection.
    if saved:
        original = r['online']['methods']['P1-reaction']
        check([v['window'] for v in original] == list(range(120)), 'archive order')
        ends = [v['end_s'] for v in original]
        check(np.allclose(ends, GRID, rtol=0., atol=1e-10), 'archive clock')
    else:
        ends = GRID
    check(all(r['source_status'].get(k) == 'available' for k in ('auth', 'http', 'flow')),
          'missing source status in comparison')
    obs = list(project(stream(r), ends))
    raw = [(None, z[0]) for z in obs]
    features = [(None, z[1]) for z in obs]
    model = models['model']
    dec = model.decisions(features, [z[2] for z in obs])
    p = np.array([item.probabilities for item in dec])
    predictions = {}
    for name, vec in [('counts', models['counts'].predict_proba(raw)),
                      ('shares', models['shares'].predict_proba(features)),
                      ('augmented', model.model.predict_proba(model._matrix(features))),
                      ('calibrated', p)]:
        predictions[name] = (vec.argmax(1), vec)
    predictions['selective'] = ([v.possible[0] if len(v.possible) == 1 else 6 for v in dec], p)
    if saved:
        predictions['P1'] = ([v['prediction'] if v['prediction'] != -1 else 6 for v in original],
                             np.array([v['b'] for v in original]))
        # Additional comparison after the first replay. The archived result
        # sometimes withholds a class even though b has a unique maximum.
        posterior = predictions['P1'][1]
        check([v['fusion_prediction'] for v in original] == posterior.argmax(1).tolist(),
              'posterior interpretation')
        predictions['P1_argmax'] = (posterior.argmax(1), posterior)
    # No truth, hidden scenario, or actual assignments enter the observer.
    y, changes = zip(*targets(r, ends))
    return dict(y=y, changes=changes, pred=predictions, normal=r['scenario'] == 0,
                reason=[v.reason for v in dec])


def metrics(rows, name, part='all'):
    actual = np.asarray([q for r in rows for q in r['y']])
    transitions = np.asarray([c for r in rows for c in r['changes']])
    mask = dict(all=np.ones(len(actual), bool), transition=transitions, stable=~transitions)[part]
    y = actual[mask]
    z = np.concatenate([r['pred'][name][0] for r in rows])[mask]
    p = np.concatenate([r['pred'][name][1] for r in rows])[mask]
    check(p.shape == (len(y), 6) and np.all(p >= 0.) and np.allclose(p.sum(1), 1.), 'probabilities')
    cm = np.zeros((6, 7), dtype=int)
    np.add.at(cm, (y, z), 1)
    per_q = {}
    f1 = []
    for q in range(6):
        n = int(cm[q].sum())
        ok, unsure = int(cm[q, q]), int(cm[q, 6])
        wrong = n - ok - unsure
        per_q['q'+str(q)] = dict(n=n, correct=ok, excluded=wrong, ambiguous=unsure,
                                 could_pass=bool(n and 5*ok >= 4*n and 20*wrong <= n))
        f1.append(2*ok / max(1, n+int(cm[:, q].sum())))
    bins = np.minimum((10*p.max(1)).astype(int), 9)
    delta = (p.argmax(1) == y).astype(float) - p.max(1)
    ece = sum(abs(float(delta[bins == k].sum())) for k in range(10))/len(y)
    return dict(n=len(y), correct=int((z == y).sum()), excluded=int(((z != y) & (z != 6)).sum()),
                ambiguous=int((z == 6).sum()), macro_f1=sum(f1)/6, phases=per_q,
                brier=float(np.square(p-np.eye(6)[y]).sum()/len(y)), ece=ece,
                log_loss=float(-np.log(np.clip(p[np.arange(len(y)), y], 1e-15, 1.)).mean()),
                confusion=cm.tolist())


def evaluate(models, records, saved):
    rows = [outputs(models, r, saved) for r in records]
    results = {}
    for name in rows[0]['pred']:
        neg = [v for r in rows if r['normal'] for v in r['pred'][name][0]]
        check(all(set(r['y']) == {0} for r in rows if r['normal']), 'S0')
        results[name] = {part: metrics(rows, name, part) for part in ('all','transition','stable')}
        results[name]['S0'] = dict(n=len(neg), false_active=sum(int(0 < q < 6) for q in neg),
                                   ambiguous=sum(int(q == 6) for q in neg))
    per_run = []
    for r, row in zip(records, rows):
        rec = {'run_id': r['run_id']}
        for name, (calls, _) in row['pred'].items():
            rec[name] = [sum(int(a == b) for a, b in zip(row['y'], calls)),
                         sum(int(a == 6) for a in calls)]
        per_run.append(rec)
    return dict(runs=len(rows), methods=results,
                reasons=dict(Counter(v for r in rows for v in r['reason'])), per_run=per_run)


def replay(root):
    with threadpool_limits(limits=1):
        models, test, sizes = train(runs(root, 'r05'))
        method = models['model']
        result = dict(sizes=sizes, temperature=method.temperature_, radius=method.support_radius_,
                      r05=evaluate(models, test, False))
        held = runs(root, 'r06')
        for profile in PROFILES:
            cohort = [r for r in held if r['profile'] == profile]
            check(len(cohort) == 72, 'profile size')
            result[profile] = evaluate(models, cohort, True)
    return result


if __name__ == '__main__':
    data = replay(Path(sys.argv[1]))
    for profile in ('r05', *PROFILES):
        for name, row in data[profile]['methods'].items():
            d = row['all']
            print(profile, name, d['correct'], d['excluded'], round(d['macro_f1'], 6),
                  row['S0']['false_active'], row['transition']['correct'], round(d['brier'], 6),
                  round(d['ece'], 6))
    if len(sys.argv) == 3:
        with Path(sys.argv[2]).open('x', encoding='utf8') as out:
            json.dump(data, out, sort_keys=True, indent=1, allow_nan=False)
            out.write('\n')
    else:
        expected = json.loads((HERE/'result.json').read_bytes())
        def verify(a, b):
            if type(b) is float:
                check(np.isclose(a, b, atol=1e-8, rtol=1e-7), 'float mismatch')
            elif isinstance(b, dict):
                check(a.keys() == b.keys(), 'different fields')
                for k, item in b.items():
                    verify(a[k], item)
            elif isinstance(b, list):
                check(len(a) == len(b), 'different length')
                for x, y in zip(a, b):
                    verify(x, y)
            else:
                check(a == b, 'different prediction count or identifier')
        verify(data, expected)
        print('Reproduced all metrics and per-run counts.')
