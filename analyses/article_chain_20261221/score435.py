"""Post-seal GUIDE 435 evaluation. Only aggregate values leave this module."""
from collections import defaultdict
from pathlib import Path
import json

from capture393d import KEY, LABELS, np, require
from score393d import paired_interval, score


NAMES = ('full','frequency','volume','own','peers','loss_ref','loss','delay_ref','delay')
CONTRASTS = (('peers','frequency'),('peers','own'),('own','volume'),
             ('volume','frequency'),('loss','loss_ref'),('delay','delay_ref'))
SUMMARY = ('brier3', 'org_brier3', 'brier_tp', 'ece_tp', 'forced_right', 'macro_f1', 'passes')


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
    """The four unchanged forecasts and the matching procedure must reproduce 430."""
    old = json.loads(Path(__file__).with_name('results430.json').read_bytes())
    require(list(LABELS) == old['classes'], '430 classes')
    for key in ('held', 'held_no_shared', 'clean_fit_clean_test', 'held_history'):
        row, ref = out[key], old[key]
        for field in ('n', 'grades', 'organizations'):
            require(row[field] == ref[field], ('430 cohort', key, field))
        for method in ('full', 'frequency', 'loss_ref', 'delay_ref'):
            actual = row['scores'][method]
            for field, value in ref['scores'][method].items():
                if field == 'tp_calibration':
                    require(actual[field] == value, ('430 calibration', key, method))
                else:
                    require(np.allclose(actual[field], value, atol=1e-12, rtol=0),
                            ('430 score', key, method, field))
            for level in ('full', 'org_full', 'org_account_full'):
                found, prior = row['matches'][level], ref['matches'][level]
                for field in ('groups', 'mixed', 'counts', 'disjoint_pairs'):
                    require(found[field] == prior[field], ('430 pairs', key, level, field))
                require(found['methods'][method] == prior['methods'][method],
                        ('430 ranking', key, level, method))


def evaluate(meta, signs, x, labels, context, objects):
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
    require((missing[:, :, [1, 2, 3, 4, 5, 6, 7, 8]] == missing[:, :, :1]).all(), 'missing account fallback')
    _, ids, size = np.unique(org, return_inverse=True, return_counts=True)
    known = np.array([a is not None and a[1]>0 for a,b,c in context])
    peer = np.array([a is not None and a[-1]>0 for a,b,c in context])
    require(np.all(~peer | known),'peer without object')
    require(np.array_equal(x[:,~known,4],x[:,~known,2]),'invalid fallback')
    subsets = {
        'known_object': (0,known),
        'different_account': (0,peer),
        'held': (0, np.ones(n, dtype=bool)),
        'held_no_shared': (0, clean),
        'clean_fit_clean_test': (1, clean),
        'held_history': (0, history),
        'small': (0, size[ids] <= 10),
        'large': (0, size[ids] > 10),
    }
    out = {}
    for key, (fit, mask) in subsets.items():
        indices = np.flatnonzero(mask)
        if not len(indices):
            require(key in ('known_object','different_account'),('missing cohort',key))
            continue
        row = metrics(indices, x[fit], y, org)
        if key in ('held','held_no_shared','clean_fit_clean_test','held_history'):
            row['matches'] = matches(indices, signs, x[fit], y, org, incident)
        out[key] = row
    check_reference(out)
    # Force exact agreement of all retained, typed objects along with account.
    # These are co-observations, not a task, authorization, or use label.
    ids = np.array([i for i in range(n) if objects[i] and signs[i][1] is not None],dtype=int)
    same = [((a,objects[i]),u,t,c) for i,(a,u,t,c) in enumerate(signs)]
    strict_pairs = {}
    for key,fit,idx in [('held',0,ids),('clean',1,ids[clean[ids]])]:
        strict_pairs[key] = matches(idx,same,x[fit],y,org,incident)['org_account_full']
    for key, row in out.items():
        if key != 'held':
            row['scores'] = {name: {k: values[k] for k in SUMMARY + ('confident',)}
                             for name, values in row['scores'].items()}
    return dict(classes=list(LABELS), methods=list(NAMES), same_objects=strict_pairs,
                confident_columns=['TP', 'unknown', 'not TP'],
                tp_calibration_columns=['n', 'mean_forecast', 'observed_tp'], **out)
