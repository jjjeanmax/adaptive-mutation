"""Decode retained bytes independently of object matching after commitment."""
from collections import Counter, defaultdict
from math import ceil
from statistics import median

from calibration369 import require
from phase_receipt409 import possibilities


def decode(words, past, copied):
    # Terminal uses the actual contents of its own two views. There is no
    # access to aliases, planned destination order, clocks or predictions.
    require(len(set(copied)) == 2 and set(copied) <= set(words))
    known = set(copied)
    if past:
        known.add(words[{1: 0, 2: 1, 4: 2, 8: 3}[past]])
    if set(words[:2]) <= known:
        return 8
    if set(words[2:]) <= known:
        return 32
    return 1


def add(c, mask, truth, timely):
    c['n'] += 1
    c['correct'] += int(mask == truth)
    c['excluded'] += int(not mask & truth)
    c['multiple'] += int(mask.bit_count() > 1)
    c['strict'] += int(timely and mask == truth)


def quantiles(x):
    v = sorted(x)
    return dict(n=len(v), median=median(v), p95=v[ceil(.95*len(v))-1], maximum=max(v))


def score(data):
    times, classes, loss = {}, {}, {}
    samples = defaultdict(lambda: defaultdict(list))
    match, effect_counts = Counter(), Counter()
    by_block = []
    for words, _, rows in data:
        pairs = defaultdict(dict)
        block = Counter()
        require(len(rows) == 240)
        for indices, past, hidden, _, runs, views in rows:
            require(len({t[-1] for t in runs.values()}) == 1)
            _, _, _, control, copied = runs['control']
            effect = decode(words, past, copied)
            require(copied == (words[indices.index(0)], words[indices.index(1)]))
            effect_counts[str(effect.bit_length()-1)] += 1
            q = effect if hidden else 1
            label = str(q.bit_length()-1)
            pair = pairs[(indices, past)]
            require(hidden not in pair)
            pair[hidden] = (q, copied, runs['bound'][0])
            require(all(runs[a][0] == effect for a in ('early', 'concurrent', 'bound')))
            for arm, (pred, got, at, read, _) in runs.items():
                sample = samples[arm]
                sample['read'].append(read)
                sample['delay'].append(read-control)
                if arm == 'control':
                    require(got is None and pred is None and at is None)
                    continue
                tally = times.setdefault(arm, Counter())
                tally['n'] += 1
                tally['later_read'] += int(read > control)
                timely = at is not None and 0 < at < min(250000000, read, control)
                tally['received'] += int(at is not None)
                tally['strict'] += int(timely)
                block[arm] += int(timely)
                if at is not None:
                    require(got == pred and 0 < at < read)
                    sample['delivery'].append(at)
                    sample['control_margin'].append(control-at)
                for rule, mask in [('conservative', possibilities(pred)), ('forced', pred),
                                   ('oracle', pred if hidden else 1)]:
                    bucket = classes.setdefault(arm, {}).setdefault(rule, {})
                    add(bucket.setdefault(label, Counter()), mask, q, timely)
            for name, variants in views.items():
                dest = loss.setdefault(name, {})
                for m in variants:
                    require(m & effect)
                    for key, mask, truth in [('receipt', m, effect),
                                             ('conservative_q' + label, possibilities(m), q)]:
                        stats = dest.setdefault(key, Counter())
                        add(stats, mask, truth, False)
                        stats.pop('strict')
        require(len(pairs) == 120)
        for p in pairs.values():
            q0, a, f = p[False]
            q, b, g = p[True]
            require(q0 == 1 and a == b and f == g)
            match['all'] += 1
            if q != q0:
                match['different'] += 1
                match['both_single_correct'] += int(f == q0 and g == q)
        by_block.append(block)
    timing = {k: {m: quantiles(v) for m, v in d.items()} for k, d in samples.items()}
    return dict(matched=match, receipts=effect_counts, timing_ns=timing, admission=times,
                strict_by_block=by_block, setup_ns=quantiles([t for _, t, _ in data]),
                classification=classes, degradation=loss)
