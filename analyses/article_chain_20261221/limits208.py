"""Post hoc limits on the *fixed* holdout. Nothing here selects a deployed threshold."""
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path
import json
import sys
import score208 as score
import capture208 as c

RESULT = c.HERE / 'limits208.json'


def threshold(buckets, positive):
    """Monotone, no tie splitting. Optimize one side without requiring the other."""
    other = 'BP' if positive == 'TP' else 'TP'
    budget = sum(v[other] for v in buckets.values())//20
    hits = errors = 0
    for p in sorted(buckets,reverse=positive=='TP'):
        v = buckets[p]
        if errors+v[other]>budget:
            break
        hits += v[positive]
        errors += v[other]
    return hits


def oracle(groups):
    """DP on allowable exclusions. Value for each number of TP hits is best BP.

    A deterministic mapping takes one of three actions on a whole bucket.
    Mixed buckets are processed once. Pure ones can always be assigned correctly.
    The two rates in the returned upper bound apply to the same mapping.
    """
    pairs = [(r['TP'],r['BP']) for r in groups.values() if r['TP'] or r['BP']]
    T = sum(x for x,_ in pairs)
    B = sum(y for _,y in pairs)
    c.check(T and B,'two populations required')
    yes = sum(x for x,y in pairs if not y)
    no = sum(y for x,y in pairs if not x)
    states = {(0,0,yes):no}
    for x,y in pairs:
        if not x or not y:
            continue
        prev = states
        states = dict(prev)
        for (miss,false,tp),bp in prev.items():
            if 20*(miss+x)<=T:
                key = (miss+x,false,tp)
                states[key] = max(states.get(key,0), bp+y)
            if 20*(false+y)<=B:
                key = (miss,false+y,tp+x)
                states[key] = max(states.get(key,0),bp)
    num = max(min(tp*B,bp*T) for (_,_,tp),bp in states.items())
    rate = Fraction(num,T*B)
    return dict(n_tp=T,n_bp=B,buckets=len(pairs),mixed=sum(bool(x and y) for x,y in pairs),
                best_tp=max(tp for _,_,tp in states),best_bp=max(states.values()),
                max_min=[rate.numerator,rate.denominator],meets_both=5*num>=4*T*B)


def diagnose(rows, labels, predictions):
    tab = defaultdict(lambda: defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    for k,(_,sig) in rows.items():
        y = labels[k]
        if y not in ('TP','BP'):
            continue
        for tag,(support,a,b,_) in zip(c.VIEWS,predictions[sig],strict=True):
            for name,p in [('pooled',a),('balanced',b)]:
                tab[tag+'/'+name][p][y] += 1
            tab[tag+'/descriptions'][c.project(sig,reduced=tag=='reduced')][y] += 1
            z = 'known' if support else 'unknown'
            for mode,p in [('pooled',a),('balanced',b)]:
                changes[tag+'/'+z+'/'+mode][y]['correct' if (p>=Fraction(1,2))==(y=='TP')
                                                else 'wrong'] += 1
            if (a>=Fraction(1,2)) != (b>=Fraction(1,2)):
                changes[tag+'/changes'][y]['improved' if (b>=Fraction(1,2))==(y=='TP')
                                           else 'worsened'] += 1
    out = {}
    for name,buckets in tab.items():
        out[name] = oracle(buckets)
        if not name.endswith('descriptions'):
            out[name]['threshold'] = {y:threshold(buckets,y) for y in ('TP','BP')}
    return dict(bounds=out,decisions=changes)


def run(source,target):
    doc,rows,forecasts,prior = c.freeze(source,target)
    c.save(c.SEALED,doc,create=False)
    labels = score.grades(target,rows,doc['train_sha256'])
    cells = defaultdict(Counter)
    for k,(_,sig) in rows.items():
        cells[k[0],sig][labels[k]] += 1
    fixed = json.loads(score.SCORE.read_bytes())
    c.check(fixed['predictions']==doc['forecasts_sha256'] and
            fixed['summary']==score.vote_report(cells,forecasts,prior),'primary score mismatch')
    return dict(predictions=doc['forecasts_sha256'], **diagnose(rows,labels,forecasts))


if __name__ == '__main__':
    c.check(sys.argv[3:] in ([], ['--write']), 'usage: Test Train [--write]')
    c.save(RESULT,run(Path(sys.argv[1]),Path(sys.argv[2])),create=bool(sys.argv[3:]))
