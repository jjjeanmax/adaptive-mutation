"""Minimum empirical size at fixed power. No model fitting or raw logs."""
from fractions import Fraction as F
import hashlib
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
DEST = HERE/'inverse302.json'
TARGET = F(4,5)
BUDGET = F(1,20)


def check(ok):
    if not ok:
        raise ValueError('inconsistent counts or certificate')


def min_size(table, target):
    """Pairs (null, alternative) per visible input. Randomization allowed."""
    check(0<=target<=1 and all(type(x) is int and x>=0 for row in table for x in row))
    n,m = map(sum,zip(*table,strict=True))
    check(n>0 and m>0)
    need = target*m
    items = sorted((F(a,b),b) for a,b in table if b)
    cost = F(0)
    for slope,b in items:
        take = min(need,b)
        cost += take*slope
        need -= take
    check(need==0)
    # For every lambda>=0, cost >= lambda*t*m - sum((lambda*b-a)_+).
    dual = max(s*target*m-sum(max(0,s*b-a) for a,b in table)
               for s in {F(0),*(r for r,_ in items)})
    check(cost==dual and 0<=cost<=n)
    return cost/n


def verify_small():
    check(min_size([(0,2),(4,0)],TARGET)==0)
    check(min_size([(3,3),(8,8)],TARGET)==TARGET)
    check(min_size([(1,4),(4,1)],TARGET)==F(1,5))
    check(min_size([(4,3),(0,1)],F(0))==0)
    check(min_size([(6,3),(3,0)],F(1))==F(2,3))
    check(min_size([(5,4),(0,4),(5,2)],TARGET)==F(1,2))

    # Independent vertex enumeration on all ordered three-bin tables with
    # entries in 0..2, no empty bin, and at least one sample of each class.
    atoms = [row for row in product(range(3),repeat=2) if row!=(0,0)]
    nchecks = 0
    for table in product(atoms,repeat=3):
        n,m = map(sum,zip(*table,strict=True))
        if not m or not n:
            continue
        for target in [BUDGET,TARGET,F(1,2),F(1)]:
            candidates = []
            for mask in product((0,1),repeat=3):
                ac = sum(row[0]*i for row,i in zip(table,mask,strict=True))
                left = target*m-sum(row[1]*i for row,i in zip(table,mask,strict=True))
                if left<=0:
                    candidates.append(F(ac,n))
                for (a,b),i in zip(table,mask,strict=True):
                    if i==0 and 0<left<=b:
                        candidates.append((ac+a*left/b)/n)
            check(min_size(table,target)==min(candidates))
            nchecks += 1
    check(nchecks==1984)


def payload():
    verify_small()
    source = ['forecasts301.json','scores301.json','scores302.json','starts302.json']
    pins = {k:hashlib.sha256((HERE/k).read_bytes()).hexdigest() for k in source}
    archive = json.loads((HERE/source[1]).read_bytes())
    grouped = {}
    for i in [4,5,10,11]:
        k = f'{i}/clean'
        cell = archive['limits'][k]['paired']['full']
        n = archive['archive'][k+'/primary'][0][3][0]
        m,a = cell['shared'],cell['shared0']
        check(a==225 and 0<m<n)
        table = [(900-a,0),(a,m),(0,n-m)]
        bound = F(cell['power'])
        check(min_size(table,bound)==BUDGET)
        size = min_size(table,TARGET)
        check(size==F(a,900)*max(0,(TARGET*n-(n-m))/m))
        check(n-m<TARGET*n)
        grouped[str(i)] = dict(n=n,shared=m,power=str(bound),
                               minimum=str(size),deterministic=str(F(a,900)))
    first = json.loads((HERE/source[2]).read_bytes())['data']
    second = json.loads((HERE/source[3]).read_bytes())
    result = {}
    for name,r in first.items():
        dest = result[name] = {}
        for j,arm in enumerate(['operation','use','lost_operation','lost_use']):
            cell = r['exact']['result'][arm]
            src = r['exact']['bins'][j]
            check(len(set(tuple(k) for k,_,_ in src))==len(src))
            table = [(a,b) for _,a,b in src]
            check(tuple(map(sum,zip(*table,strict=True)))==(cell['n0'],cell['n1']))
            check(min_size(table,F(cell['bound']))==BUDGET)
            dest[arm] = str(min_size(table,TARGET))
            if arm in ('operation','lost_operation'):
                check(cell==second['exact'][name][arm])
    for arm in ['use','lost_use']:
        sums = {k:sum(r[arm][k] for r in second['exact'].values())
                for k in ('n0','n1','fp','tp','correct_both','reversed')}
        print(arm,sums)
    return dict(pins=pins,target=str(TARGET),r08b=grouped,mole=result)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    out = payload()
    for cohort in ('r08b','mole'):
        for name,row in out[cohort].items():
            print(name,{k:round(100*float(F(v)),4) for k,v in row.items() if isinstance(v,str)})
    raw = (json.dumps(out,indent=2,sort_keys=True)+'\n').encode()
    if sys.argv[1:]==['--write']:
        with DEST.open('xb') as f:
            f.write(raw)
    check(DEST.read_bytes()==raw)
