"""Aggregate conservation, partial order of decisions and label collision bounds."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def require(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def load(name):
    return json.loads((HERE/name).read_bytes())


def check():
    doc,s = load('results440b.json'),load('seal440b.json')
    g,clock,l = doc['groups'],doc['clock'],doc['limits']
    require(doc['seal']==s and s['blocks']==240 and s['targets']==480)
    require(s['registrations']==2*s['deliveries']==7632)
    require(l['all']==dict(n=240,same=180,same_context=120))
    partitions = [('both','neither','same','different'),('fast','slow')]
    for prefix in ('','pair_'):
        sets = partitions+[tuple('q'+str(i) for i in range(int(bool(prefix)),6))]
        if not prefix:
            sets.append(('first','second'))
        for labels in sets:
            for m,bank in g[prefix+'all'].items():
                for arm,totals in bank.items():
                    for k,n in totals.items():
                        require(n==sum(g[prefix+x][m][arm][k] for x in labels))
            base = l if prefix else clock
            for key,n in base['all'].items():
                require(n==sum(base[x][key] for x in labels))
    for label,bank in g.items():
        for m,arms in bank.items():
            for arm,x in arms.items():
                require(x['reserve']<=x['extra']<=x['strict']<=x['local']<=x['exact']<=x['n'])
                require(x['confirmed']<=x['early']<=x['exact'])
                require(x['excluded']<=x['n']-x['exact'] and x['new_exclusion']<=x['excluded'])
                if label.startswith('pair_'):
                    key = label[5:]
                    collision = 'same' if arm in ('missing','base') else 'same_context'
                    require(x['exact']<=l[key]['n']-l[key][collision])
                else:
                    require(x['strict']<=clock[label]['strict']<=clock[label]['at_service'])
                    require(x['local']<=clock[label]['local']<=clock[label]['within'])
                    require(x['confirmed']<=clock[label]['confirmed']<=clock[label]['early'])
                    require(x['n']==clock[label]['n'])
                if label.endswith('slow'):
                    require(not (x['early'] or x['strict'] or x['local']))
                if arm in ('include','missing'):
                    require(x['new_exclusion']==0)
    # A hit on one member of a collision rules out its partner's true q.
    # Among all pairs H0 <= noncollision_pairs + sum E(q>=1) under the 5% cap.
    allowed = sum(g['q'+str(q)]['full']['base']['n']//20 for q in range(1,6))
    need = (4*g['q0']['full']['base']['n']+4)//5
    require(allowed==10 and need==192)
    print('q0 hit ceiling given q1..q5 exclusion caps, minimum',240-120+allowed,need)
    print('clock check',clock['all'])


if __name__=='__main__':
    check()
