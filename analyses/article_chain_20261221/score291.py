"""Only after a successful reproduction of the seal, read target grades."""
from math import fsum, isfinite
import sys
import capture291 as cap
from capture291 import HERE, check, LOCK, save, NAMES, Path, json, Counter, defaultdict, sha256
import score217b as base

OUT = HERE/'score291.json'
OTHER = {'BP':'TP', 'TP':'BP'}
ERRORS = ('brier', 'macro_brier', 'ece')


def decision(p, force=False):
    if force:
        return 'TP' if p >= .5 else 'BP'
    return 'TP' if p >= .95 else 'BP' if p <= .05 else 'uncertain'


def outcome(t):
    for g, row in t.items():
        row['n'] = row.total()
    gates = {g:t[g]['n'] > 0 and 5*t[g][g] >= 4*t[g]['n'] and
             20*t[g][h] <= t[g]['n'] for g, h in OTHER.items()}
    return dict(matrix=dict(t), gates=gates)


def performance(grades, forecasts, i):
    tab = defaultdict(Counter)
    org = defaultdict(list)
    bins = [[] for _ in range(10)]
    actual = [0]*10
    n = correct = 0
    for k, g in grades.items():
        p = forecasts[k][i]
        check(isfinite(p) and 0 <= p <= 1, 'bad probability')
        tab[g][decision(p)] += 1
        if g not in OTHER:
            continue
        n += 1
        correct += decision(p, True) == g
        y = int(g == 'TP')
        org[k[0]].append((p-y)**2)
        b = min(9, int(10*p))
        bins[b].append(p)
        actual[b] += y
    groups = [dict(n=len(v), actual=h, sum_prob=fsum(v)) for v,h in zip(bins,actual)]
    errors = [(fsum(v),len(v)) for v in org.values()]
    risk = dict(n=n, orgs=len(org), forced_correct=correct,
                brier=fsum(e for e,m in errors)/n,
                macro_brier=fsum(e/m for e,m in errors)/len(errors),
                ece=fsum(abs(b['sum_prob']-b['actual']) for b in groups)/n, bins=groups)
    return dict(**outcome(tab), risk=risk)


def paired(pairs, forecasts, i):
    tab = defaultdict(Counter)
    order = Counter()
    rows = {name:Counter(correct=0, reverse=0, same=0, uncertain=0)
            for name in ('strict','forced')}
    for a,b in pairs:
        p,q = forecasts[a][i], forecasts[b][i]
        tab['TP'][decision(p)] += 1
        tab['BP'][decision(q)] += 1
        order['right' if p>q else 'wrong' if p<q else 'tie'] += 1
        for threshold, counts in rows.items():
            x,y = (decision(v,threshold=='forced') for v in (p,q))
            label = ('uncertain' if 'uncertain' in (x,y) else 'same' if x==y
                     else 'correct' if x=='TP' else 'reverse')
            counts[label] += 1
    return dict(**outcome(tab), n=len(pairs), order=order, **rows)


def compare(new, control):
    test = {k:new['risk'][k]<control['risk'][k] for k in ERRORS}
    for g,h in OTHER.items():
        test[g] = new['matrix'][g].get(h,0) <= control['matrix'][g].get(h,0)
    for sample in ('pairs','trim'):
        a,b = new[sample]['strict'],control[sample]['strict']
        test[sample] = a['correct']>b['correct'] and a['reverse']<=b['reverse']
    return test


def run(source,target):
    lock,pairs,forecasts = cap.freeze(source,target)
    save(LOCK,lock,False)
    grades = base.labels_from(target,forecasts[1])
    previous = json.loads(base.OUT.read_bytes())
    comp,mixed,trim = base.paired(grades,pairs)
    check(comp==previous['composition'] and Counter(grades.values())==previous['cases'],
          'different verdicts or pairing')
    results = {}
    useful = True
    for lag, predictions in forecasts.items():
        check(predictions.keys()==grades.keys(),'case mismatch')
        methods = {}
        for i,name in enumerate(NAMES):
            m = performance(grades,predictions,i)
            m['pairs'] = paired(mixed,predictions,i)
            m['trim'] = paired(trim,predictions,i)
            methods[name] = m
        r = methods['local']['risk']
        prior = previous['lag'][str(lag)]['methods']['local']['risk']
        check(all(abs(r[k]-prior[k])<1e-10 for k in (*ERRORS,'n','orgs','forced_correct')),
              'control changed')
        tests = compare(methods['activity'],methods['signal'])
        useful &= all(tests.values())
        results[lag] = dict(methods=methods, comparison=tests)
    check(set(results)=={1,7},'lag coverage')
    return dict(seal=sha256(LOCK.read_bytes()).hexdigest(),composition=comp,
                cases=Counter(grades.values()),lag=results,useful=useful)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']),'reference target [--write]')
    save(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:]))
