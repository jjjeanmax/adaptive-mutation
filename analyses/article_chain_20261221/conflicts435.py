"""Retrospective compatibility of two reference conventions, not a predictor."""
from collections import Counter
from fractions import Fraction
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from r08_425b import ARCHIVE, read_archive, reference, require


def bound(n,m,k):
    """Two fixed entry cohorts. Exactly k shared positions require distinct answers.

    Even an oracle cannot get credit on both references at a shared conflict.
    An answer containing both labels avoids exclusion but earns no singleton.
    Grant all other positions to the oracle. This is a relaxation, independent
    of what labels are attainable in any actual implementation.
    """
    require(0<k<=min(n,m))
    need = ((4*n+4)//5,(4*m+4)//5)
    forced = max(0,need[0]-n+k),max(0,need[1]-m+k)
    free = m//20,n//20
    # i positions answer the left label, j the right, k-i-j contain both.
    # An unrelated singleton or exclusion is dominated by giving both.
    choices = [(i,j) for i in range(k+1) for j in range(k-i+1)]
    def best(pair):
        i,j = pair
        return min(Fraction(n-k+i,n),Fraction(m-k+j,m))
    possible = [(i,j) for i,j in choices if i<=free[0] and j<=free[1]]
    best_any = max(map(best,choices))
    best_limited = max(map(best,possible))
    require((best_any>=Fraction(4,5))==(sum(forced)<=k))
    require((best_limited>=Fraction(4,5))==(sum(forced)<=k and
            all(x<=a for x,a in zip(forced,free,strict=True))))
    ceilings = [max(n-k+i for i,j in possible),max(m-k+j for i,j in possible)]
    require(ceilings==[n-k+min(k,m//20),m-k+min(k,n//20)])
    return dict(n=[n,m],shared_conflicts=k,required=list(need),forced=list(forced),
                max_errors=[n//20,m//20],ceilings=ceilings,
                best_min_without_error_limit=[best_any.numerator,best_any.denominator],
                best_min_with_error_limit=[best_limited.numerator,best_limited.denominator],
                feasible=best_limited>=Fraction(4,5))


def groups(rec):
    out = Counter()
    prev = {}
    for x,f in zip(rec['q'],reference(rec),strict=True):
        lane = f[0]
        left,right = x[4],x[5]
        a,b = prev.get(lane,(left,right))
        prev[lane] = left,right
        if a!=left:
            out['time',left] += 1
        if b!=right:
            out['order',right] += 1
        if a!=left and b!=right:
            out['common'] += 1
            if left!=right:
                require(f[1] and f[-1])
                out['collision',left,right] += 1
    return out


def summary():
    parts = [groups(rec) for rec in read_archive()]
    total = sum(parts,Counter())
    prior = json.loads((HERE/'results435c.json').read_bytes())['results']['full']['groups']
    for axis in ['time','order']:
        for q in range(6):
            require(total[axis,q]==prior[axis]['to_q'+str(q)][0][0])
    conflicts = [k for k in total if k[0]=='collision']
    require(conflicts==[('collision',1,0)])
    def evaluate(c):
        return bound(c['time',1],c['order',0],c['collision',1,0])
    minus = [evaluate(total-p) for p in parts]
    return dict(archive=ARCHIVE,records=len(parts),both_entry=total['common'],
                cohorts=['q1_time','q0_order'],oracle=evaluate(total),
                files_with_conflict=sum(bool(p[conflicts[0]]) for p in parts),
                leave_one_out_feasible=sum(v['feasible'] for v in minus),
                leave_one_out_min_conflicts=min(v['shared_conflicts'] for v in minus),
                leave_one_out_below_80_even_without_limits=sum(
                    5*v['best_min_without_error_limit'][0]<4*v['best_min_without_error_limit'][1]
                    for v in minus))


if __name__=='__main__':
    require(sys.argv[1:] in (['--verify'],['--write']))
    doc = summary()
    path = HERE/'conflicts435.json'
    if sys.argv[1]=='--write':
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,indent=2,sort_keys=True)
            f.write('\n')
    require(doc==json.loads(path.read_bytes()))
    print(doc)
