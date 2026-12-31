"""Post-seal GUIDE 420 evaluation. Only aggregate values leave this module."""
from collections import defaultdict
import json

from capture393d import KEY, LABELS, git, np, require
from score393d import paired_interval, score


NAMES = ('full', 'presence', 'frequency', 'tail', 'loss', 'delay', 'types', 'types_tail')
CONTRASTS = (
    ('tail', 'frequency'), ('presence', 'full'), ('frequency', 'presence'),
    ('frequency', 'full'), ('tail', 'full'), ('loss', 'tail'), ('delay', 'tail'),
    ('loss', 'frequency'), ('delay', 'frequency'), ('types_tail', 'types'),
    ('types', 'full'), ('types_tail', 'tail'),
)


def metrics(indices, x, y, org):
    """Keep case weighting and unweighted organization means separate."""
    truth = y[indices]
    organizations, inverse = np.unique(org[indices], return_inverse=True)
    stats, by_org, diffs = {}, {}, {}
    for j, name in enumerate(NAMES):
        stats[name], by_org[name] = score(truth, x[indices, j], inverse, True)
    for new, base in CONTRASTS:
        delta = by_org[new] - by_org[base]
        interval = paired_interval(delta)
        diffs[new+'-'+base] = dict(
            mean=float(delta.mean()), ci=interval,
            won_tied_lost=[int(np.sum(delta < -1e-12)), int(np.sum(np.abs(delta) <= 1e-12)),
                           int(np.sum(delta > 1e-12))],
            meets=bool(interval[1] < 0 and all(stats[new][k] <= stats[base][k]
                                                for k in ('brier3', 'ece_tp'))))
    return dict(n=len(indices), organizations=len(organizations),
                grades=np.bincount(truth, minlength=3).tolist(), scores=stats, diffs=diffs)


def matches(indices, signs, x, y, org, incident):
    """Rebuild disjoint TP-BP matches at each level, once for all eight arms.

    No case is repeated inside a level. Different levels are alternative
    pairings of the same population, so their counts must not be added.
    """
    result = {}
    for depth, name in enumerate(('full', 'org_full', 'org_account_full')):
        partitions = defaultdict(lambda: ([], []))
        sizes = [0, 0]
        for i in indices:
            grade = int(y[i])
            if grade > 1:
                continue
            base, account, _, _ = signs[i]
            key = (base,)
            if depth:
                key += (int(org[i]),)
            if depth == 2:
                if account is None:
                    continue
                key += (account,)
            partitions[key][grade].append(i)
            sizes[grade] += 1

        def rank(i):
            return signs[i][2], int(incident[i]), int(org[i])

        positive, negative = [], []
        mixed = 0
        for tp, bp in partitions.values():
            if not tp or not bp:
                continue
            mixed += 1
            # zip deliberately discards excess cases of the larger class.
            for a, b in zip(sorted(tp, key=rank), sorted(bp, key=rank)):
                positive.append(a)
                negative.append(b)
        n = len(positive)
        require(len(set(positive + negative)) == 2*n, 'reused case')
        counts = {}
        for j, method in enumerate(NAMES):
            p, q = x[positive, j, 0], x[negative, j, 0]
            right = int(np.sum(p > q))
            reverse = int(np.sum(p < q))
            equal = int(np.sum(p == q))
            both = int(np.sum((p >= .95) & (q <= .05)))
            wrong = int(np.sum((p <= .05) & (q >= .95)))
            require(right + reverse + equal == n and both <= right and wrong <= reverse,
                    'pair accounting')
            counts[method] = dict(correct=right, reverse=reverse, tie=equal,
                                  both_correct_confident=both, both_wrong_confident=wrong,
                                  both_confident=int(np.sum(((p >= .95) | (p <= .05)) &
                                                            ((q >= .95) | (q <= .05)))))
        require(counts['full']['tie'] == n, 'unequal full predictions on identical profiles')
        result[name] = dict(groups=len(partitions), mixed=mixed, counts=sizes,
                            disjoint_pairs=n, methods=counts)
    require(result['org_account_full']['disjoint_pairs'] <= result['org_full']['disjoint_pairs']
            <= result['full']['disjoint_pairs'], 'nested pairing')
    return result


def check_reference(out):
    """Compare the original arm and both original pairing levels with 393D."""
    old = json.loads(git('show', 'HEAD:./results393d.json'))
    require(list(LABELS) == old['classes'], '393D classes')
    for key in ('held', 'held_single', 'held_no_shared'):
        for field in ('n', 'grades', 'organizations'):
            require(out[key][field] == old[key][field], ('393D cohort', key, field))
        actual = out[key]['scores']['full']
        for field, value in old[key]['scores']['full'].items():
            if field == 'tp_calibration':
                require(actual[field] == value, '393D calibration')
            else:
                require(np.allclose(actual[field], value, atol=1e-12, rtol=0),
                        ('393D full mismatch', key, field))
    for level in ('full', 'org_full'):
        reference = old['ambiguity'][level]
        found = out['held']['matches'][level]
        require({k: found[k] for k in reference} == reference, ('393D pairs', level))


def evaluate(meta, signs, x, labels):
    """Join grades only after predictions are fixed. Never export matching keys."""
    labeled = meta.join(labels, on=KEY, how='left').sort(KEY)
    require(meta.select(KEY).equals(labeled.select(KEY)), 'label order')
    n = len(signs)
    require(n == labeled.height and x.shape == (2, n, len(NAMES), 3), 'forecast shape')
    require(np.isfinite(x).all() and (x >= 0).all() and (x <= 1).all()
            and np.allclose(x.sum(axis=3), 1., atol=1e-12, rtol=0), 'probabilities')
    require((labeled['first_alerts'].to_numpy() == 1).all(), 'held first-alert ties')
    require(all(g in LABELS for g in labeled['grade']), 'missing held grade')
    y = np.array([LABELS.index(g) for g in labeled['grade']])
    org = labeled['OrgId'].to_numpy()
    incident = labeled['IncidentId'].to_numpy()
    single = labeled['alerts'].to_numpy() == 1
    clean = ~labeled['shared'].to_numpy()
    history = np.zeros(n, dtype=bool)
    unavailable = np.zeros(n, dtype=bool)
    for i, (_, account, _, counts) in enumerate(signs):
        require((account is None) == (counts is None), 'missing account/counts')
        unavailable[i] = account is None
        if counts is not None:
            total, a, d, common = counts
            require(account is not None and account >= 0 and
                    0 <= common <= min(a, d) and a+d-common <= total, 'history margins')
            history[i] = a > 0
    missing = x[:, unavailable]
    require((missing[:, :, 1:6] == missing[:, :, :1]).all() and
            (missing[:, :, 6] == missing[:, :, 7]).all(), 'missing history fallback')
    all_test = np.ones(n, dtype=bool)
    subsets = {
        'held': (0, all_test),
        'held_single': (0, single),
        'held_no_shared': (0, clean),
        'clean_fit_clean_test': (1, clean),
        'held_history': (0, history),
        'held_history_no_shared': (0, history & clean),
        'clean_history': (1, history & clean),
        'held_single_history': (0, single & history),
        'clean_single_history': (1, clean & single & history),
    }
    out = {}
    for key, (fit, mask) in subsets.items():
        indices = np.flatnonzero(mask)
        if not len(indices):
            out[key] = dict(n=0)
            continue
        row = metrics(indices, x[fit], y, org)
        row['matches'] = matches(indices, signs, x[fit], y, org, incident)
        out[key] = row
    check_reference(out)
    return dict(classes=list(LABELS), methods=list(NAMES),
                confident_columns=['TP', 'unknown', 'not TP'],
                tp_calibration_columns=['n', 'mean_forecast', 'observed_tp'], **out)
