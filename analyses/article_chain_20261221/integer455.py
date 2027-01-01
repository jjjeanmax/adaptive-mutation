"""Post hoc integer optimum for a singleton TP under two false-confirmation caps.

Only anonymous compositions from 455C are used. No keys or fitted decisions.
"""
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
from random import Random
import sys
import numpy as np


def require(cond):
    if not cond:
        raise ValueError('inconsistent counts or bound')


def pack(rows, B, F):
    # v[i,j] gives the best TP count for caps i,j inclusive, not exact costs.
    require(type(B) is int and B>=0 and type(F) is int and F>=0)
    require(sum(a*n for a,b,f,n in rows)<2**31)
    v = np.zeros((B+1,F+1),dtype=np.int32)
    free = 0
    for a,b,f,n in rows:
        require(all(type(k) is int and k>=0 for k in (a,b,f,n)))
        if not a:
            continue
        if not b and not f:
            free += a*n
            continue
        n = min(n,B//b if b else n,F//f if f else n)
        k = 1
        while n:
            m = min(n,k)
            i,j = m*b,m*f
            # Allocate an independent source before updating the overlapping slice.
            trial = v[:B+1-i,:F+1-j]+m*a
            dst = v[i:,j:]
            np.maximum(dst,trial,out=dst)
            n -= m
            k *= 2
    return free+int(v[B,F])


def tests():
    rng = Random(4553)
    for _ in range(120):
        rows = [(rng.randrange(6),rng.randrange(5),rng.randrange(5),rng.randrange(1,5))
                for _ in range(4)]
        b,f = rng.randrange(9),rng.randrange(9)
        best = 0
        for ns in product(*(range(r[3]+1) for r in rows)):
            i,j,k = [sum(n*r[t] for r,n in zip(rows,ns,strict=True)) for t in range(3)]
            if j<=b and k<=f:
                best = max(best,i)
        require(best==pack(rows,b,f)==pack(rows[::-1],b,f))


def compute(info):
    rows = info['counts_of_counts']
    g = info['limits']['TruePositive']
    t,b,f = g['counts']
    x,y = b//20,f//20
    u,v = map(Fraction,g['prices'])
    dual = u*x+v*y+sum(n*max(0,a-u*i-v*j) for a,i,j,n in rows)
    top = pack(rows,x,y)
    require(0 <= top <= dual <= Fraction(g['bound']) <= t)
    return dict(caps=[x,y], exact_tp=top, required=g['goal'], shortfall=max(0,g['goal']-top),
                tp=t, price_ceiling=str(dual), singleton_tp=sum(n for a,i,j,n in rows
                                                             if a==a+i+j==1))


def witness(info):
    rows = info['counts_of_counts']
    selected = [r for r in rows if 9*r[0]>9*r[1]+5*r[2]]
    counts = [sum(r[j]*r[3] for r in selected) for j in range(3)]
    tied = sum(n for a,b,f,n in rows if (a,b,f)==(1,1,0))
    require(counts==[7194,943,802] and tied==66)
    return dict(positive=counts, tied_units=tied, chosen_units=21,
                target_counts=[counts[0]+21,counts[1]+21,counts[2]])


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--verify']))
    tests()
    here = Path(__file__).parent
    data = json.loads((here/'results455c.json').read_bytes())['results']
    results = {part:{k:compute(info) for k,info in d.items()} for part,d in data.items()}
    w = witness(data['all']['bounded'])
    require(results['all']['bounded']['exact_tp']==w['target_counts'][0])
    output = dict(optima=results,witness=w)
    dest = here/'integer455.json'
    if not sys.argv[1:]:
        with dest.open('x',encoding='utf8',newline='\n') as f:
            json.dump(output,f,sort_keys=True,indent=2)
            f.write('\n')
    require(json.loads(dest.read_bytes())==output)
    for label,d in results.items():
        print(label,{k:v['exact_tp'] for k,v in d.items()})
