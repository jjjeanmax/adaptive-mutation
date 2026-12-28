"""Cross-check counts, original baselines, and thresholds from stored aggregates."""
import json
from collections import Counter
import score256 as old
import score291b as trial
from capture291b import a, check, ARMS, OUT, pins


def verify():
    res = json.loads(trial.OUT.read_bytes())
    prior = json.loads(old.DEST.read_bytes())['measures']
    check(a.c.digest(OUT)==res['forecast'] and pins()==json.loads(OUT.read_bytes())['pins'])
    check(len(res['results'])==8)
    for name in ARMS:
        joint = res['totals'][name]
        cond = 0
        total = Counter()
        for key,group in res['results'].items():
            row = group[name]
            scores = row['cells']
            gates = []
            n = row['totals']['unresolved']
            for q,v in enumerate(row['limits']):
                k = 'q'+str(q)
                p = scores[k]
                n += p['n']
                check(p['correct']+p['wrong']+p['ambiguous']==p['n'])
                check(p['wrong']<=p['excluded']<=p['wrong']+p['ambiguous'])
                ok = v[4][0]>0 and 5*v[0][1]>=4*v[0][0] and 20*v[2][2]<=v[2][0]
                gates.append(ok)
                check(not ok or all(5*c>=4*m and 20*e<=m for m,c,e in v))
            check(gates==row['by_phase'] and row['passed']==all(gates))
            cond += all(gates)
            check(n==row['totals']['n'])
            if name.startswith('base'):
                prev = prior[key+'/'+name]
                check(trial.bounds.summarize(row['limits'])==prev['limits'])
                for label in ('first','pairs',*[f'q{i}' for i in range(6)]):
                    for metric in ('correct','n') if label=='pairs' else ('correct','n','excluded'):
                        check(scores[label][metric]==prev['cells'][label][metric])
            p = scores['pairs']
            check(p['correct']<=min(p['routine'],p['other']))
            check(sum(scores.get('pair_q'+str(i),{}).get('n',0) for i in range(1,6))==p['n'])
            check(p['n']>=sum(p[k] for k in ('correct','reverse','same','uncertain')))
            total.update(p)
        check(cond==joint['conditions'] and total==joint['cells']['pairs'])
        print(name,cond,total['correct'],total['n'])


if __name__=='__main__':
    verify()
