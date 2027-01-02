"""Post hoc finite bounds and release alternatives, not another timed trial.

The declared minimum may vary by service, never by role. Compare a single
fixed service contract and one that knows when extra detail is mandatory.
"""
from collections import Counter
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify478 import design, closure, recover, VIEWS, X, REV, source, validate, require
sys.path.insert(0,str(HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'))
from phase_effect478 import Job, common


def canonical(part):
    return tuple(min(c) for c in part)


def project(known, allowed, requested, required):
    # First limit to A and F, then to the public minimum. No private role.
    z = canonical(known)
    _, shared = common(Job(1, canonical(allowed), canonical(requested), z))
    _, result = common(Job(1, shared, tuple(required), z))
    return [{j for j in X if result[j] == result[i] and z[i] == z[j]} for i in X]


def check():
    data = source('478',REV,'effect')
    validate(data)
    repeats = len(data['seal']['codes'])*len(data['seal']['profiles'])
    actual = data['by']
    totals = Counter()
    ambiguous = 0
    for v in VIEWS:
        z,a,requests,(w,p) = design(v)
        seen = requests if v!='missing' else (z,z)
        full = [closure(a,t) for t in seen]
        can = [recover(requests[0],w),recover(requests[1],p)]
        dual = can[0] & can[1]
        if v in ('same','legit','chain','missing'):
            require(seen[0]==seen[1],v)
            ambiguous += len(X)*repeats
        # Even with an oracle for the role, any common output is constant on
        # each full component. If W cannot be recovered there, this is final.
        possible = dual & recover(full[0],w)
        if v=='legit':
            require(seen[0]==seen[1] and [i%2 for i in w]==p,v)
            possible = set()
        totals['bound'] += len(possible)*repeats
        totals['base'] += len(dual)*repeats
        for method in ('unrestricted','fixed','contract'):
            need = [i//8 for i in X] if method=='fixed' else w
            output = (full if method=='unrestricted' else
                      [project(z,a,t,need) for t in seen])
            for i,part in enumerate(output):
                require(all(full[i][x] <= part[x] for x in X),(v,i,method))
            ok = recover(output[0],w)
            detail = recover(output[1],p)
            require(ok<=can[0] and detail<=can[1],v)
            good = (dual & ok)-detail
            if method=='unrestricted':
                require(len(ok)*repeats == actual[v+'/phase/q0']['ok'],v)
                require(len(detail)*repeats == actual[v+'/phase/q5']['ok'],v)
            else:
                require(good==possible,(v,method))
            for key,items in [('W',ok),('P',detail),('both',good)]:
                totals[method+'/'+key] += len(items)*repeats
        print(v,len(dual)*repeats,len(possible)*repeats)
    n = len(X)*len(VIEWS)*repeats
    upper = n-ambiguous+n//20
    require((n,ambiguous,upper)==(1280,512,832),'recognition')
    require((totals['bound'],totals['base'])==(704,992),'protection')
    print('H upper',upper,'need',(4*n+4)//5)
    print(dict(totals))


if __name__=='__main__':
    check()
