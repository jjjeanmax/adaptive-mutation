"""Passive experiment with anonymized data. Forecast only labelled-out folds."""
import os
for v in ('OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS', 'OMP_NUM_THREADS'):
    os.environ[v] = '1'
from hashlib import sha256
import json
from pathlib import Path
from pickletools import genops
import stat
from struct import unpack_from
import subprocess
import sys
import warnings

import numpy as np
from scipy import sparse
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(LAB))
from fraud166 import CACHE, NAME, N, COLUMNS, data_source, verify, decode, check
from phase_destination_profile import profile
from score395b import threshold, score

NAMES = ('constant', 'op', 'history', 'history_op', 'context', 'destination', 'range')
warnings.simplefilter('error', ConvergenceWarning)


def read():
    for path in (CACHE.parent, CACHE, CACHE/'deps', CACHE/'vocab.csv', CACHE/(NAME+'.rar')):
        check(not os.lstat(path).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
              if os.name == 'nt' else not path.is_symlink())
    data, vocab = data_source(False)
    verify(NAME+'.pkl', data)
    # Pinned column order and storage verified in 166. Read primitive
    # values only. Keep the verdict field opaque until its fold is allowed.
    strings, names, memo = [], [], []
    previous = x = labels = None
    for op, value, offset in genops(data):
        kind = op.name
        if offset == 192:
            check(kind == 'BYTEARRAY8' and len(value) == N*32)
            x = np.frombuffer(value, '<f8').reshape((4, N)).T
        if offset == 3791325:
            check(kind == 'BYTEARRAY8' and len(value) == N*16)
            labels = memoryview(value)[N*8:]
        if 5476383 < offset <= 100242624:
            if kind in ('BINUNICODE', 'SHORT_BINUNICODE'):
                strings.append(value)
            elif kind in ('BINGET', 'LONG_BINGET'):
                check(0 <= value < len(memo) and isinstance(memo[value], str))
                strings.append(memo[value])
            else:
                check(kind in ('MEMOIZE', 'FRAME', 'MARK', 'APPENDS'))
        if 100242779 <= offset <= 100242885 and kind == 'SHORT_BINUNICODE':
            names.append(value)
        if kind == 'MEMOIZE':
            memo.append(previous if type(previous) is str else None)
        previous = value
        if kind == 'BYTEARRAY8':
            previous = None
    check(names == COLUMNS and len(strings) == 2*N and labels is not None)
    check(x.shape == (N, 4) and np.all(np.isfinite(x)) and np.min(x) > 0 and np.max(x) <= 1)
    folds = np.empty(N, dtype=int)
    keys, history, current = [], [], []
    for j in range(N):
        seq, _ = decode(strings[j], strings[j+N], vocab)
        h = sha256(b'395'+json.dumps(seq, separators=(',', ':')).encode()).digest()
        folds[j] = int.from_bytes(h[:8], 'big') % 5
        keys.append(seq[-4:] if len(seq) >= 4 and None not in seq[-4:] else None)
        history.append(' '.join(str(t) for t in seq[-33:-1]))
        current.append(str(seq[-1]))
    features = []
    for row in x:
        p = profile(*map(float, row))
        features.append((*p.raw, *p.correction))
    return labels, folds, keys, history, current, np.asarray(features, dtype=np.float64)


def verdicts(encoded, include):
    result = np.full(N, -1, dtype=int)
    for i in np.flatnonzero(include):
        y, = unpack_from('<q', encoded, int(i)*8)
        check(y in (0, 1))
        result[i] = y
    return result


def vector(text, train, bounds):
    tf = TfidfVectorizer(token_pattern=r'(?u)\b\w+\b', ngram_range=bounds,
                         dtype=np.float64, sublinear_tf=False)
    tf.fit(text[j] for j in train)
    return tf.transform(text)


def fit_all(fold, payload):
    raw, folds, keys, history, current, x = payload
    train = np.flatnonzero((folds != fold) & (folds != (fold+1) % 5))
    valid = np.flatnonzero(folds == (fold+1) % 5)
    test = np.flatnonzero(folds == fold)
    observed = verdicts(raw, folds != fold)
    check(set(observed[train]) == {0, 1} and np.all(observed[test] == -1))
    predictions, flags, counts = {}, {}, {}
    def publish(name, features):
        if features is None:
            prob = np.full(N, observed[train].mean())
        else:
            model = LogisticRegression(C=1.0, solver='lbfgs', max_iter=1000, tol=1e-8)
            model.fit(features[train], observed[train])
            prob = model.predict_proba(features)[:, 1]
        cut = threshold(observed[valid], prob[valid])
        predictions[name] = prob[test]
        flags[name] = (prob[test] >= cut).astype(int)
        counts[name] = float(cut)
    publish('constant', None)
    publish('op', vector(current, train, (1, 1)))
    hist = vector(history, train, (1, 3))
    publish('history', hist)
    op = vector(current, train, (1, 1))
    both = sparse.hstack((hist, op), format='csr')
    publish('history_op', both)
    for size, name in ((3, 'context'), (4, 'destination'), (8, 'range')):
        publish(name, sparse.hstack((both, x[:, :size]), format='csr'))
    check(tuple(predictions) == NAMES)
    return test, predictions, flags, counts


def signature(result):
    indices, probabilities, alerts, cuts = result
    h = sha256(indices.astype('<i8').tobytes())
    for name in NAMES:
        h.update(name.encode())
        h.update(probabilities[name].astype('<f8').tobytes())
        h.update(alerts[name].astype('uint8').tobytes())
    return dict(n=len(indices), outputs=h.hexdigest(), cuts=cuts)


def assess(payload, runs):
    raw, folds, keys, history, current, x = payload
    probs = {k: np.full(N, np.nan) for k in NAMES}
    flags = {k: np.full(N, -1, dtype=int) for k in NAMES}
    for fold, (indices, p, a, _) in enumerate(runs):
        check(np.array_equal(indices, np.flatnonzero(folds == fold)))
        for k in NAMES:
            probs[k][indices], flags[k][indices] = p[k], a[k]
    labels = verdicts(raw, folds < len(runs))
    return score(labels, keys, folds, probs, flags, x[:, 3])


def output(name, obj):
    text = json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=1, allow_nan=False)
    path = HERE/name
    if path.exists():
        check(json.loads(path.read_bytes()) == json.loads(text))
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(text+'\n')


def confirm(name, sig):
    doc = json.loads(subprocess.check_output(['git', 'show', 'HEAD:./'+name], cwd=HERE))
    check(doc == sig)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--cross'], ['--score']))
    payload = read()
    first = fit_all(0, payload)
    seal = signature(first)
    if len(sys.argv) == 1:
        output('seal395b.json', seal)
    else:
        confirm('seal395b.json', seal)
        output('primary395b.json', assess(payload, [first]))
        runs = [first]
        for j in range(1, 5):
            runs.append(fit_all(j, payload))
        hashes = list(map(signature, runs))
        if sys.argv[1] == '--cross':
            output('cross395b.json', hashes)
        else:
            confirm('cross395b.json', hashes)
            output('results395b.json', assess(payload, runs))
    print('validated', sys.argv[1:], seal['n'])
