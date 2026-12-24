"""Calibrate a joint phase and persistence estimator on r05 development only."""
from bisect import bisect_left
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import random
import sys
import numpy as np
from scipy.special import log_softmax, softmax
from scipy.optimize import minimize_scalar
from sklearn.ensemble import HistGradientBoostingClassifier

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from phase_replay.density_fit import (load as original, runs, check, sha, write,
    split, MODES, perturbed, slices, SOURCES, threadpool_limits, intervals, weights,
    transform, thin, attach, PREVIOUS)
from phase_replay.gaps_fit import numeric, rank
from phase_survival import PairStream, LAG, CHANGED, Survival

BASE = '65a564508ee260bff32075dae901c79e583380794afbd50985ddbaa9e3865e0c'
FILES = ('phase_survival.py', 'phase_replay/survival_fit.py',
         '../../analyses/article_chain_20261221/SURVIVAL94.md')


def target(stamps, labels, t, u):
    """stamps contains changes only. A change at either endpoint invalidates use."""
    j = bisect_left(stamps, t) - 1
    check(j >= 0 and u > t, 'unlabelled pair')
    return labels[j], CHANGED if j+1 < len(stamps) and stamps[j+1] <= u else labels[j]


def collect(payload):
    part, records, j = payload
    words, base, vocab, _ = original(BASE)
    state = PairStream(words, base, vocab)
    rng = random.Random((91001 if part == 'train' else 91201) + j)
    mode = MODES[j]
    initial, joint, available, normal, rows, w = [], [], [], [], [], []
    for i, record in enumerate(records):
        use = mode
        links = [record]
        if mode in ('overlay', 'heavy'):
            choices = [s for s in records if s['scenario'] == 0 and s['family'] != record['family']]
            if choices:
                copy = random.Random(0)
                copy.setstate(rng.getstate())
                links.append(copy.choice(choices))
            else:
                use = 'clean' if mode == 'overlay' else 'combined'
        if use in PREVIOUS:
            events, grid, f = perturbed(record, use, records, rng)
        else:
            events, grid, f = transform(record, 'clean')
            events = thin(events, use, rng, state.core.core.state.stream.lex)
        attach(events, links, f)
        tt, qq = intervals(record, f)
        key = ('fit', str(i))
        first = len(rows)
        for k, (u, batch) in enumerate(slices(events, grid[:-1])):
            _, _, _, x = state.cut(key, u, batch, SOURCES)
            if k < LAG:
                continue
            start, end = target(tt, qq, grid[k-LAG], u)
            initial.append(start)
            joint.append(end)
            available.append(x is not None)
            normal.append(record['scenario'] == 0)
            if x is not None:
                rows.append(np.asarray(x, dtype=np.float64))
        state.close(key)
        w.extend(weights([False]*(len(rows)-first), 1.) / len(records))
    return part, mode, tuple(map(np.asarray, (rows, initial, joint, available, normal, w)))


def metrics(y, joint, calls, normal):
    cm = np.zeros((6, 7), dtype=int)
    np.add.at(cm, (y, calls), 1)
    n = cm.sum(1)
    wrong = n - cm.diagonal() - cm[:, 6]
    hits = np.bincount(y[(calls == joint) & (calls != CHANGED)], minlength=6)
    false = np.mean((calls[normal] > 0) & (calls[normal] < 6))
    return max(float(max(wrong/n)), float(false)), float(min(hits/n)), float(
        np.mean(2*cm.diagonal()/(n+cm.sum(0)[:6])))


def build(train, valid):
    x = np.concatenate([r[0] for r in train])
    y = np.concatenate([r[2][r[3]] for r in train])
    w = np.concatenate([r[5] for r in train])/len(train)
    check(abs(w.sum()-36*476) < 1e-6, 'weights')
    g = HistGradientBoostingClassifier(learning_rate=.1, max_iter=80, max_leaf_nodes=15,
            min_samples_leaf=40, max_bins=63, l2_regularization=1., early_stopping=False, random_state=94)
    g.fit(x, y, sample_weight=w)
    check(list(g.classes_) == list(range(7)), 'absent classes')
    output = numeric(g)
    logits = [g.decision_function(z[0]) for z in valid]

    def loss(v):
        return np.mean([-np.mean(log_softmax(s/np.exp(v), axis=1)[np.arange(len(s)), z[2][z[3]]])
                        for s, z in zip(logits, valid, strict=True)])

    t = minimize_scalar(loss, bounds=(np.log(.05), np.log(20.)), method='bounded')
    check(t.success, 'calibration')
    temp = float(np.exp(t.x))
    conf = [softmax(z/temp, axis=1) for z in logits]
    candidates = []
    for pct in range(50, 100):
        results = []
        for p, (_, start, joint, avail, normal, _) in zip(conf, valid, strict=True):
            calls = np.full(len(start), CHANGED, dtype=int)
            calls[avail] = np.where(p.max(1) >= pct/100, p.argmax(1), CHANGED)
            results.append(metrics(start, joint, calls, normal))
        candidates.append(dict(threshold=pct/100, worst_exclusion=max(s[0] for s in results),
                               worst_hit=min(s[1] for s in results),
                               macro_f1=sum(s[2] for s in results)/len(results)))
    best = max(candidates, key=rank)
    model = dict(output, temperature=temp, threshold=best['threshold'])
    head = Survival(model)
    for p, (vx, *_) in zip(conf, valid, strict=True):
        idx = range(0, len(vx), 17)
        check(np.allclose([head.score(vx[j])[1] for j in idx], p[::17], atol=1e-12, rtol=0.),
              'unfaithful numerical export')
    return model, dict(train_rows=len(y), temperature=temp, selected=best, candidates=candidates,
                       raw_nll=float(loss(0)), calibrated_nll=float(t.fun))


def fit(root, dest):
    check(not dest.exists(), 'destination exists')
    tr, va = split(runs(root, 'r05'))
    inputs = [(part, rows, j) for part, rows in [('train', tr), ('tune', va)] for j in range(len(MODES))]
    samples = {'train': [], 'tune': []}
    details = {'train': {}, 'tune': {}}
    with ProcessPoolExecutor(max_workers=5) as pool:
        for part, mode, pack in pool.map(collect, inputs):
            _, start, joint, available, _, _ = pack
            stats = dict(cuts=len(start), rows=int(available.sum()),
                         classes=np.bincount(joint[available], minlength=7).tolist())
            print(part, mode, stats, flush=True)
            samples[part].append(pack)
            details[part][mode] = stats
    model, summary = build(samples['train'], samples['tune'])
    dest.mkdir()
    path = dest/'survival.json'
    write(path, model)
    write(dest/'selection.json', dict(model=summary, sha=sha(path), base=BASE, parts=details,
                                      files={f: sha(LAB/f) for f in FILES}))
    print(summary['selected'], sha(dest/'selection.json'), flush=True)


def load(pin):
    folder = HERE/'survival'
    path = folder/'selection.json'
    check(sha(path) == pin, 'selection')
    info = json.loads(path.read_bytes())
    check({f: sha(LAB/f) for f in FILES} == info['files'] and info['base'] == BASE, 'sources')
    words, base, vocab, heads = original(BASE)
    path = folder/'survival.json'
    check(sha(path) == info['sha'], 'weights')
    return PairStream(words, base, vocab), heads, Survival(json.loads(path.read_bytes()))


if __name__ == '__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]), Path(sys.argv[2]))
