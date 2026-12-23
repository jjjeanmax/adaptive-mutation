"""Post hoc feasibility study only. No private indicator enters a live decision."""
from collections import Counter, defaultdict
from itertools import product
import gzip
import json
import sys
from bound62 import HERE, audit, bound, semantic, check, wire


def frontier(pairs, need, zero_cap, other_cap):
    """For each exact cost on q0, maximize q0 hits subject to the other class's limits."""
    # Pairs are counts (zero,other). A q0 singleton costs 'other', a qj singleton
    # costs 'zero'. A set containing both costs nothing and earns no hits.
    table={(0,0,0):0}
    left=sum(b for _,b in pairs)
    for a,b in sorted(pairs,reverse=True):
        left-=b
        nxt={}
        for (z,e,h),v in table.items():
            for nz,ne,nh,nv in ((z,e,h,v),(z+a,e,h+b,v),(z,e+b,h,v+a)):
                if nz>zero_cap or ne>other_cap or nh+left<need:
                    continue
                key=(nz,ne,min(nh,need))
                if nv>nxt.get(key,-1):
                    nxt[key]=nv
        table=nxt
    scores={}
    for (z,e,h),v in table.items():
        if h>=need:
            scores[z]=max(scores.get(z,-1),v)
    return scores


def combine(first,second,cap):
    out={}
    for k,v in first.items():
        for i,j in second.items():
            if k+i<=cap:
                out[k+i]=max(out.get(k+i,-1),v+j)
    return out


def solve(hist, minimum, limit):
    certain=Counter()
    pairs=defaultdict(list)
    for g in hist.values():
        if len(g)==1:
            certain.update(g)
        else:
            check(len(g)==2 and 'q0' in g)
            k,=[i for i in g if i!='q0']
            pairs[k].append((g['q0'],g[k]))
    cap=limit['q0']
    best={0:certain['q0']}
    costs={}
    for k in sorted(set(minimum)-{'q0'}):
        group=frontier(pairs[k],max(0,minimum[k]-certain[k]),cap,limit[k])
        costs[k]=min(group,default=None)
        best=combine(best,group,cap)
    value=max(best.values(),default=None)
    return dict(possible=value is not None and value>=minimum['q0'],
                required_q0=minimum['q0'],max_q0_with_other_gates=value,
                minimum_q0_errors_for_each_other_gate=costs,
                pure=dict(certain),mixed={k:sorted(v) for k,v in pairs.items()})


def brute(cells,need,zlim,elim):
    out={}
    for choices in product((0,1,2),repeat=len(cells)):
        z=e=h=v=0
        for c,(a,b) in zip(choices,cells):
            if c==1:
                z+=a
                h+=b
            elif c==2:
                e+=b
                v+=a
        if z<=zlim and e<=elim and h>=need:
            out[z]=max(v,out.get(z,-1))
    return out


def analyse():
    for cells in ([],[(1,1)],[(1,2),(4,1),(3,2),(2,2)]):
        for bounds in product(range(7),range(5),range(4)):
            check(frontier(cells,*bounds)==brute(cells,*bounds))
    rows=audit.replay('full')
    def load(name):
        raw=gzip.decompress((HERE/('attempt62/full/'+name+'.jsonl.gz')).read_bytes())
        return list(map(json.loads,raw.splitlines()))
    obs,owners,records=load('observed'),load('owner'),load('receiver')
    sizes=Counter(r['truth'] for r in rows)
    cap={k:v//20 for k,v in sizes.items()}
    minima={k:(4*v+4)//5 for k,v in sizes.items()}
    cases={}
    for detail in (False,True):
        for mode in ('absent','session','attempt'):
            hist=defaultdict(Counter)
            for i,r in enumerate(rows):
                p=obs[i//2]['input'][i%2]
                # The two extra conditions are counterfactual, closed records only.
                flag=0
                if mode=='session':
                    flag=int(any(owners[j]['initial']!=owners[j]['final'] for j in (i,i^1)))
                elif mode=='attempt':
                    flag=int(owners[i]['initial']!=owners[i]['final'])
                hist[(semantic(p,detail),flag)][r['truth']]+=1
            exact=solve(hist,minima,cap)
            relaxed,best=bound(hist,sum(cap.values()))
            exact.update(pooled_max=relaxed['pooled_max'],
                         minimum_pooled_errors=best[sum(minima.values())])
            cases[('position' if detail else 'relative')+'_'+mode]=exact
    return dict(cases=cases,denominators=dict(sizes),caps=cap,minima=minima,
                measured_change_indicator=False,
                arrivals_before_work={k:sum(e['outputs'][k]['received']<r['start']
                        for n,e in enumerate(obs) for r in records[2*n:2*n+2]) for k in audit.ARMS})


if __name__=='__main__':
    data=analyse()
    path=HERE/'feasibility62.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    check(wire(data)==wire(json.loads(path.read_bytes())))
    for name,r in data['cases'].items():
        print(name,r['pooled_max'],r['possible'],r['max_q0_with_other_gates'],
              r['minimum_q0_errors_for_each_other_gate'])
    print('Before start:',data['arrivals_before_work'])
