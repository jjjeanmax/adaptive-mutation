"""Read-only diagnostic of the 72 slower_agent r06 runs after model freeze.

One observation is the whole stream of one run at a 200 ms cut. Equality
uses the complete sparse projection and an explicit current-window flag,
without rounding, before probabilities or a threshold. A separate calculation
uses the actual frozen vocabulary. The ceiling sums the largest observed
label count per equal input. It uses labels after the fact, so it bounds
in-sample deterministic classification on these inputs only. Neither purity
nor a singleton observation proves that a label is identifiable elsewhere.

In the paired tables the first letter denotes ordered, the second ranked.
C = correct, E = wrong, U = unknown. The same_cut control applies the old
probability threshold (0.86) to both frozen models, retaining their individual
temperatures. This is diagnostic only. It does not refit either model.
"""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import tarfile


HERE = Path(__file__).resolve().parent
REPLAY = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/phase_replay'
R06 = 'article2_final_20261101T182938Z.tar.gz'
ARCHIVE = '3ba218890c4f5ceb80bdf5d1b90353511990495c1316da8e731ddf14bc5ec1c9'
MODELS = {
    'ordered': 'bc7c054af8c8a02e3dc9a928e8ed8bd61145a51c878e86f6f440dc7f73b31d89',
    'ranked': '02c49fa426013217eba0b0dd55753b9ccda404830db9dd9772d04a503d1f79b8',
}


def require(condition):
    if not condition:
        raise ValueError('unexpected archive, model or count')


def cohort(root):
    path = root / R06
    with path.open('rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == ARCHIVE)
    with tarfile.open(path, 'r|gz') as archive:
        for item in archive:
            if item.isfile() and '/runs/' in item.name and item.name.endswith('.json'):
                r = json.load(archive.extractfile(item))
                if r['profile'] == 'slower_agent':
                    require(all(r['source_status'][s] == 'available' for s in ('http', 'flow', 'auth')))
                    yield r


def symbol(e, sizes):
    if e['source'] == 'auth':
        return '45' if e['success'] else '46'
    size = bisect_right((32, 64, 256, 1024), e['bytes']) if sizes else 0
    if e['source'] == 'flow':
        return str(47 + size)
    require(e['source'] == 'http')
    method = {'GET': 0, 'POST': 1}.get(e['method'], 2)
    status = 0 if e['status']//100 == 2 else 1 if e['status'] in (401, 403) else 2
    return str(15*method + 5*status + size)


def tokens(word):
    padded = ('^', *word, '$')
    for a, b, c in zip(padded, padded[1:], padded[2:]):
        yield ('u'+b, 'l'+a+'.'+b, 'r'+b+'.'+c, 't'+a+'.'+b+'.'+c)
    yield (('g'+'.'.join(word),) if len(word) <= 12 else ()) + ('n'+str(min(12, len(word))),)


def ranked(groups, ids, depth):
    last = groups[-depth:][::-1]
    weights = [math.exp(-2*i/depth) for i in range(len(last))]
    result = Counter()
    for i, (start, stop) in enumerate(last):
        counts = Counter(k for terms in tokens(ids[start:stop]) for k in terms)
        for k, n in counts.items():
            if i == 0:
                result['last_'+k] = math.log1p(n)
            result['mean_'+k] += weights[i]/sum(weights) * math.log1p(n)
    return result


def ordered(groups, ids, times, end, stop, span):
    bag = Counter()
    for start, finish in groups:
        for i, terms in enumerate(tokens(ids[start:finish]), start):
            age = end - times[min(i, finish-1)]
            if age <= span:
                for k in terms:
                    bag[k] += math.exp(-2*age/span)
    result = {k: math.log1p(v) for k, v in bag.items()}
    for prefix, low, high in [('new', 0., .1), ('past', .1, .2)]:
        part = [ids[i] for i in range(bisect_left(times, end-.21), stop)
                if low < round(end-times[i], 10) <= high]
        for j, n in Counter(part).items():
            result[prefix+j] = n/len(part)
    return result


def load(name):
    raw = (REPLAY/name/(name+'.json')).read_bytes().replace(b'\r\n', b'\n')
    require(hashlib.sha256(raw).hexdigest() == MODELS[name])
    model = json.loads(raw)
    return model, dict(zip(model['terms'], zip(*model['weights'])))


def classify(pair, observed, features):
    m, coefficients = pair
    known = {k: v for k, v in features.items() if k in coefficients}
    logits = m['bias'][:]
    for k, v in known.items():
        for i, weight in enumerate(coefficients[k]):
            logits[i] += v*weight
    top = max(logits)
    confidence = 1/sum(math.exp((a-top)/m['temperature']) for a in logits)
    winner = logits.index(top)
    ready = bool(observed and known)
    return winner, winner if ready and confidence >= m['threshold'] else 6, known, confidence, ready


def summarize_groups(grouped, labels):
    rows = []
    for group in grouped.values():
        selected = [(q, family) for q, family in group if q in labels]
        if selected:
            rows.append((Counter(q for q, _ in selected), len(set(f for _, f in selected))))
    out = dict(groups=len(rows), windows=sum(c.total() for c, _ in rows),
               singleton_windows=sum(c.total() == 1 for c, _ in rows),
               mixed_groups=sum(len(c) > 1 for c, _ in rows),
               mixed_windows=sum(c.total() for c, _ in rows if len(c) > 1),
               cross_family_mixed_windows=sum(c.total() for c, f in rows if f > 1 and len(c) > 1),
               ceiling=sum(max(c.values()) for c, _ in rows))
    out['by_label'] = {'q'+str(q): dict(n=sum(c[q] for c, _ in rows),
                    singleton=sum(c[q] for c, _ in rows if c.total() == 1),
                    pure=sum(c[q] for c, _ in rows if len(c) == 1),
                    cross_family_pure=sum(c[q] for c, f in rows if len(c) == 1 and f > 1))
                       for q in labels}
    return out


def audit(root):
    models = {k: load(k) for k in MODELS}
    tables = {name: defaultdict(list) for name in ('full', 'vocabulary', 'full_without_flag')}
    matrix, lost, recovered = defaultdict(Counter), Counter(), Counter()
    ids, families = set(), Counter()
    for r in cohort(root):
        ids.add(r['run_id'])
        families[r['family']] += 1
        records = sorted(r['events'], key=lambda e: e['received_s'])
        times = [e['received_s'] for e in records]
        raw, compact = [[symbol(e, sizes) for e in records] for sizes in (True, False)]
        truth = sorted(r['truth'], key=lambda x: x['time_s'])
        ends = [i*.2 for i in range(1, 121)]
        require([d['end_s'] for d in r['online']['methods']['P1-reaction']] == ends)
        prev = 0
        for end in ends:
            lo, stop = bisect_left(times, round(end-.8, 10)), bisect_left(times, end)
            observed = stop > prev
            prev = stop
            # Both frozen projections use 20 ms groups in the last 800 ms.
            cuts = [lo] + [i for i in range(lo+1, stop) if times[i]-times[i-1] > .02] + [stop]
            groups = [(a, b) for a, b in zip(cuts, cuts[1:]) if b > a]
            x = ranked(groups, compact, 8)
            before = classify(models['ordered'], observed, ordered(groups, raw, times, end, stop, .6))
            after = classify(models['ranked'], observed, x)
            q = next(a['state'] for a in reversed(truth) if a['time_s'] < end)
            full = tuple(sorted(x.items()))
            for name, key in [('full', (observed, full)), ('full_without_flag', full),
                              ('vocabulary', (observed, tuple(sorted(after[2].items()))))]:
                tables[name][key].append((q, r['family']))
            common = after[0] if after[4] and after[3] >= models['ordered'][0]['threshold'] else 6
            if before[1] == q and after[1] == 6:
                lost['unavailable' if not after[4] else 'different_winner' if after[0] != q else
                     'threshold_only' if common == q else 'still_below_old_cut'] += 1
            if before[1] == 6 and after[1] == q:
                recovered['same_winner' if before[0] == q else 'different_winner'] += 1
            for mode, old, new in [('maximum', before[0], after[0]), ('threshold', before[1], after[1]),
                                   ('same_cut', before[1], common)]:
                a, b = ('U' if v == 6 else 'C' if v == q else 'E' for v in (old, new))
                for label in ('all', 'q'+str(q)):
                    matrix[mode, label][a+b] += 1
    require(len(ids) == 72 and len(families) == 36 and set(families.values()) == {2})
    require(matrix['threshold', 'all'].total() == 8640)
    subsets = {'all': range(6), 'q035': (0, 3, 5), 'q03': (0, 3), 'q05': (0, 5), 'q35': (3, 5)}
    return dict(profile='slower_agent', runs=len(ids), families=len(families),
                models=MODELS, archive=ARCHIVE, correct_to_unknown=dict(lost),
                unknown_to_correct=dict(recovered),
                ordered_to_ranked={mode: {k: dict(v) for (m, k), v in matrix.items() if m == mode}
                                   for mode in ('maximum', 'threshold', 'same_cut')},
                groups={k: {s: summarize_groups(grouped, labels) for s, labels in subsets.items()}
                        for k, grouped in tables.items()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archives', type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.archives), sort_keys=True, indent=2))
