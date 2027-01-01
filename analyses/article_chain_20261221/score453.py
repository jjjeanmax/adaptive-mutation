"""Post-seal GUIDE 441 evaluation. Only aggregate values leave this module."""
from collections import defaultdict
from pathlib import Path
import json

from capture393d import KEY, LABELS, np, require
from score393d import paired_interval, score


NAMES = ('full','bounded','pair','loss_ref','loss','delay_ref','delay')
CONTRASTS = (('pair','bounded'),('pair','full'),('loss','loss_ref'),('delay','delay_ref'))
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
    """Rebuild disjoint TP-BP matches at each level, once for all seven arms.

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
        if depth==2 and n:
            paired = bootstrap(x[positive],x[negative],org[positive])
        else:
            paired = {}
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
                            disjoint_pairs=n, methods=counts, bootstrap=paired)
    require(result['org_account_full']['disjoint_pairs'] <= result['org_full']['disjoint_pairs']
            <= result['full']['disjoint_pairs'], 'nested pairing')
    return result


def bootstrap(a,b,groups):
    org, inverse, counts = np.unique(groups,return_inverse=True,return_counts=True)
    by_org = []
    rng = np.random.default_rng(453)
    draws = rng.integers(0,len(org),size=(2000,len(org)))
    weight = counts[draws].sum(axis=1)
    def summary(v):
        return [float(v.sum()/len(groups)),*map(float,np.quantile(
            v[draws].sum(axis=1)/weight,[.025,.975]))]
    for j in range(len(NAMES)):
        u,v = a[:,j,0], b[:,j,0]
        by_org.append(np.bincount(inverse,weights=(u>v)+.5*(u==v)))
    out = {'organizations':len(org),'largest':int(counts.max())}
    for ref,model in ((1,2),(3,4),(5,6)):
        out[NAMES[model]] = summary(by_org[model])
        out[NAMES[model]+'-base'] = summary(by_org[model]-by_org[ref])
    return out


def check_reference(out):
    """The three unchanged forecasts and the matching procedure must reproduce 441."""
    old = json.loads(Path(__file__).with_name('results441.json').read_bytes())
    require(list(LABELS) == old['classes'], '441 classes')
    for key in ('held', 'held_no_shared', 'clean_fit_clean_test', 'held_history'):
        row, ref = out[key], old[key]
        for field in ('n', 'grades', 'organizations'):
            require(row[field] == ref[field], ('441 cohort', key, field))
        for method in ('bounded', 'loss', 'delay'):
            new = method if method=='bounded' else method+'_ref'
            actual = row['scores'][new]
            for field, value in ref['scores'][method].items():
                if field == 'tp_calibration':
                    require(actual[field] == value, ('441 calibration', key, method))
                else:
                    require(np.allclose(actual[field], value, atol=1e-12, rtol=0),
                            ('441 score', key, method, field))
            for level in ('full', 'org_full', 'org_account_full'):
                found, prior = row['matches'][level], ref['matches'][level]
                for field in ('groups', 'mixed', 'counts', 'disjoint_pairs'):
                    require(found[field] == prior[field], ('441 pairs', key, level, field))
                require(found['methods'][new] == prior['methods'][method],
                        ('441 ranking', key, level, method))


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
    _, ids, size = np.unique(org, return_inverse=True, return_counts=True)
    subsets = {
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
        row = metrics(indices, x[fit], y, org)
        if key in ('held','held_no_shared','clean_fit_clean_test','held_history'):
            row['matches'] = matches(indices, signs, x[fit], y, org, incident)
        out[key] = row
    check_reference(out)
    for key, row in out.items():
        if key != 'held':
            row['scores'] = {name: {k: values[k] for k in SUMMARY + ('confident',)}
                             for name, values in row['scores'].items()}
    return dict(classes=list(LABELS), methods=list(NAMES),
                confident_columns=['TP', 'unknown', 'not TP'],
                tp_calibration_columns=['n', 'mean_forecast', 'observed_tp'], **out)
