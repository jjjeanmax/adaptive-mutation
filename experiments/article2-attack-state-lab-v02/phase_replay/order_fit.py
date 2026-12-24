"""Only r05 train/validation. Select a causal classifier before replaying test."""
from bisect import bisect_left
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from phase_replay.replay import GRID, runs, targets, stream, check, threadpool_limits
from phase_order import SequenceStream
from scipy.special import log_softmax
from scipy.optimize import minimize_scalar
import numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression

SOURCES = {'http': True, 'flow': True, 'auth': True}
CONTROL = {'ordered': True, 'sizes': True}


def write(path, data):
    with path.open('x', encoding='utf8', newline='\n') as f:
        json.dump(data, f, sort_keys=True, indent=1, allow_nan=False)
        f.write('\n')


def sha(path):
    return hashlib.sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def frames(events, settings, ends=GRID, sources=None):
    state = SequenceStream(**settings)
    start = 0
    for i, end in enumerate(ends):
        stop = bisect_left(events, (end,), lo=start)
        yield state.cut(('archive', 'aggregate'), end, events[start:stop],
                        sources[i] if sources is not None else SOURCES)
        start = stop


def dataset(records, settings):
    rows, y, avail, normal = [], [], [], []
    for r in records:
        check(all(r['source_status'][k]=='available' for k in SOURCES), 'source unavailable')
        for (x, status), (q, _) in zip(frames(stream(r), settings), targets(r, GRID)):
            rows.append(x)
            avail.append(status == 'observed')
            y.append(q)
            normal.append(r['scenario'] == 0)
    return rows, np.asarray(y), np.asarray(avail), np.asarray(normal)


def design(train, valid, settings):
    rows, y, _, _ = dataset(train, settings)
    validation, labels, avail, normal = dataset(valid, settings)
    counts = Counter(k for x in rows for k in x)
    vec = DictVectorizer()
    train_x = vec.fit_transform([{k:v for k,v in x.items() if counts[k] >= 5} for x in rows])
    return (vec.get_feature_names_out().tolist(), train_x, y, vec.transform(validation),
            labels, avail, normal)


def counts(y, calls, normal):
    cm = np.zeros((6,7), dtype=int)
    np.add.at(cm, (y, calls), 1)
    n = cm.sum(1)
    correct = cm.diagonal()
    wrong = n - correct - cm[:, 6]
    hits = correct/n
    risk = wrong/n
    s0 = np.mean((calls[normal] > 0) & (calls[normal] < 6))
    f1 = np.mean(2*correct / (n + cm.sum(0)[:6]))
    return dict(correct=correct.tolist(), excluded=wrong.tolist(), support=n.tolist(),
                worst_exclusion=float(max(s0, max(risk))),
                worst_hit=float(min(hits)), s0_risk=float(s0), macro_f1=float(f1))


def rank(stats):
    return (-max(0., stats['worst_exclusion']-.05), stats['worst_hit'], stats['macro_f1'])


def fit(data, settings, strength):
    names, train_x, y, validation, labels, avail, normal = data
    model = LogisticRegression(C=strength, max_iter=1500, random_state=17).fit(train_x, y)
    check(list(model.classes_) == list(range(6)) and max(model.n_iter_) < 1500, 'fitting')
    scores = model.decision_function(validation)

    def loss(t):
        return -log_softmax(scores / np.exp(t), axis=1)[np.arange(len(labels)), labels].mean()

    opt = minimize_scalar(loss, bounds=(np.log(.05),np.log(20.)), method='bounded')
    check(opt.success, 'calibration')
    temp = float(np.exp(opt.x))
    p = np.exp(log_softmax(scores / temp, axis=1))
    candidates = []
    for k in range(50, 100):
        t = k / 100
        stats = counts(labels, np.where(avail & (p.max(1) >= t), p.argmax(1), 6), normal)
        candidates.append(dict(stats, threshold=t))
    best = max(candidates, key=rank)
    info = dict(settings=settings, strength=strength, temperature=temp, threshold=best['threshold'],
                validation=best, terms_count=len(names), nll=float(loss(opt.x)),
                nll_before=float(loss(0.)))
    fitted = dict(terms=names, weights=model.coef_.tolist(), bias=model.intercept_.tolist(), **info)
    return info, fitted


def fit_and_save(root, output):
    rows = runs(root, 'r05')
    train, valid = [[r for r in rows if r['split'] == key] for key in ('train','validation')]
    check(len(train)==len(valid)==36 and
          not {r['family'] for r in train} & {r['family'] for r in valid}, 'family overlap')
    results = []
    for gap, span in product([.01, .02, .04], [.2, .4, .6]):
        settings = dict(gap=gap, span=span, **CONTROL)
        data = design(train, valid, settings)
        for strength in (.25, 1., 4.):
            results.append(fit(data, settings, strength))
    best, model = max(results, key=lambda pair: rank(pair[0]['validation']))
    models = dict(ordered=model)
    for name, flag in (('without_size', 'sizes'), ('unordered', 'ordered')):
        settings = dict(best['settings'], **{flag:False})
        models[name] = fit(design(train, valid, settings), settings, best['strength'])[1]
    output.mkdir(exist_ok=True)
    for name, params in models.items():
        write(output/(name+'.json'), params)
        print(name, params['settings'], params['strength'], params['threshold'],
              params['validation']['worst_hit'], params['validation']['worst_exclusion'])
    write(output/'selection.json', dict(candidates=[r[0] for r in results], selected=best,
          fit_runs=36, validation_runs=36, source=sha(LAB/'phase_order.py'),
          models={n:sha(output/(n+'.json')) for n in models}))


if __name__ == '__main__':
    with threadpool_limits(limits=1):
        fit_and_save(Path(sys.argv[1]), Path(sys.argv[2]))
