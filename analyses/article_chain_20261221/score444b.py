"""Post-seal GUIDE 444B evaluation. Only aggregate values leave this module."""
from collections import defaultdict
from pathlib import Path
import json

from capture393d import KEY, LABELS, np, require
from score393d import paired_interval, score


NAMES = ('bounded','simple','hierarchy')
CONTRASTS = (('hierarchy','bounded'), ('simple','bounded'), ('hierarchy','simple'))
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
    """Rebuild disjoint TP-BP matches at each level, once for all three arms.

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
        result[name] = dict(groups=len(partitions), mixed=mixed, counts=sizes,
                            disjoint_pairs=n, methods=counts)
    require(result['org_account_full']['disjoint_pairs'] <= result['org_full']['disjoint_pairs']
            <= result['full']['disjoint_pairs'], 'nested pairing')
    return result


def evaluate(meta, signs, x, labels):
    labeled = meta.join(labels,on=KEY,how='left').sort(KEY)
    require(meta.select(KEY).equals(labeled.select(KEY)), 'alignment')
    y = np.array([LABELS.index(g) for g in labeled['grade']])
    org = labeled['OrgId'].to_numpy()
    incident = labeled['IncidentId'].to_numpy()
    clean = ~labeled['shared'].to_numpy()
    old = json.loads(Path(__file__).with_name('results441.json').read_bytes())
    all_rows = np.ones(len(y),dtype=bool)
    out = {}
    for key,j,subset,r,ref in (
            ('held',0,all_rows,0,'bounded'),('loss',0,all_rows,1,'loss'),
            ('delay',0,all_rows,2,'delay'),('clean_fit_clean_test',1,clean,0,'bounded')):
        indices = np.flatnonzero(subset)
        row = metrics(indices,x[j,:,r],y,org)
        base = old[key if ref=='bounded' else 'held']
        for field in ('grades','n','organizations'):
            require(row[field]==base[field],'cohort')
        for field in (*SUMMARY, 'confident'):
            require(np.allclose(row['scores']['bounded'][field],base['scores'][ref][field],
                                atol=1e-12,rtol=0),field)
        if key in ('held','clean_fit_clean_test'):
            row['matches'] = matches(indices,signs,x[j,:,r],y,org,incident)
            for level,match in row['matches'].items():
                require(match['methods']['bounded']==base['matches'][level]['methods']['bounded'],
                        'paired comparison')
        out[key] = row
    deltas = [row['diffs']['hierarchy-bounded']['mean'] for row in out.values()]
    out['improved'] = bool(out['held']['diffs']['hierarchy-bounded']['meets'] and max(deltas)<0)
    return out
