"""Audit 414 totals, regenerate 414B content and compute information frontiers."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json
from itertools import product

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture414 import fixtures, require, digest, KINDS, verify_or_write
import capture414b as b


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def original():
    seal = load('seal414')
    s = load('results414')
    cases = fixtures()
    require(digest([row[2] for row in cases])==seal['label_hash'])
    require(len(cases)==seal['blocks']==180 and s['seal']==seal['observations'])
    require(sum(len(x[0])+1 for block,_,_ in cases
                for x in block['series'])*6==seal['calls']==s['calls'])
    for key,v in s['all'].items():
        for col,x in v.items():
            for groups in (KINDS,['q'+str(i) for i in range(6)],
                           ['branch0','branch1','branch2'],['parallel','serial']):
                require(x==sum(s[k][key][col] for k in groups))
        require(0<=v['plus50']<=v['strict']<=v['own']<=v['exact']<=v['unique']<=360)
        require(v['exact']+v['excluded']<=v['n']==360)
        for group in ('all',*KINDS):
            hit = s['pairs'][group][key]
            base = s[group][key]
            require(2*hit['n']==base['n'])
            for col in ('exact','strict','plus50'):
                require(2*hit[col]<=base[col]<=hit['n']+hit[col])
            require(hit['excluded']<=base['excluded']<=2*hit['excluded'])
    require(all(v==dict(n=180,overlap=90) for v in s['overlap'].values()))
    for split in ('ended','continued'):
        for method in ('root','closed'):
            k = split+'_'+method
            for key,v in s['end'][k].items():
                require(v==s['end'][k+'_child'][key]+s['end'][k+'_direct'][key])
    for name in ('ended_closed','ended_root'):
        v = s['end'][name]
        require(v['late']+v['ontime']==180)
    for v in s['timing_ns'].values():
        require(0<=v['median_low']<=v['p95']<=v['high'])


def regenerate():
    a,build,rows = data = b.capture()
    summary = load('seal414b2')
    require(digest([a,[(tag,[r[:-1] for r in tasks]) for tag,tasks in rows]])==
            summary['content'])
    results = load('results414b')
    require(results['seal']==summary['observations'])
    require(results['totals']==b.score(data)['totals'])
    # Independent exhaustive enumeration of fixed-per-header predictions by
    # directly intersecting all header completions with the branch condition.
    for n,branch,j,k,old,fixed,free,err in a:
        if n==6:
            require(fixed==2 and free==10)
            continue
        def mechanism(h):
            i,l,r,s = map(int,format(h,'04b'))
            actual = branch==0 or (branch==1 and (r or s)) or (
                branch==2 and i!=l and r and not s)
            return n if actual else (n+1)%6
        possible = {mechanism(z) for z in range(16) if z&k==j&k}
        require(fixed==sum(1<<p for p in possible) and not fixed&~free)
        require(all(1<<mechanism(j^(1<<p))&v for p,v in enumerate(err)))
    return rows


def frontier(rows,variant,scope=None):
    # Optimistic oracle. Only individual history, operation and mechanism
    # observations, never a row identifier, order, time, role or neighbour.
    classes = defaultdict(Counter)
    for (kind,case),(block,_,(side,q)) in zip(rows,fixtures(),strict=True):
        if scope is not None and kind!=scope:
            continue
        for i in range(2):
            h,c = block['series'][i]
            header,fixed,free,blind,_,_ = case[i]
            event = h,tuple(c),block['op']
            if variant=='all_signals':
                event += (header,fixed,free,blind,block['branch'])
            elif variant!='history':
                event += ({'blind':blind,'fixed':fixed,'free':free}[variant],)
            classes[event][q if i==side else 0] += 1
    # Decompose by the only possible nonzero phase of a mixed class.
    require(all(len(set(row)-{0})<=1 for row in classes.values()))
    pure = sum(sum(x.values()) for x in classes.values() if len(x)==1)
    dp = {0:0}
    for q in range(1,6):
        # At most 1 exclusion for each of 36 and 9 for q0 out of 180.
        sub = {(err,0):hit for err,hit in dp.items()}
        for cell in classes.values():
            if q not in cell or len(cell)==1:
                continue
            more = dict(sub)
            for (e0,ei),correct in sub.items():
                for state,reward in [((e0+cell[0],ei),cell[q]),
                                     ((e0,ei+cell[q]),cell[0])]:
                    if state[0]<=(9 if scope is None else 3) and state[1]<=(1 if scope is None else 0):
                        more[state]=max(more.get(state,0),correct+reward)
            sub = more
        dp = {}
        for (e0,ei),hit in sub.items():
            dp[e0] = max(dp.get(e0,0),hit)
    return dict(cells=len(classes),pure=pure, mixed=sum(len(v)>1 for v in classes.values()),
                mandatory=sum(max(cell.values()) for cell in classes.values()),
                max_with_budgets=pure+max(dp.values()))


def external():
    data = load('external414')
    audits = load('accounts414')
    a = audits['by_group']
    require(data['prefix_sha256']==audits['prefix'])
    require(sum(a['strict'].values())==33070 and sum(a['eligible'].values())==12811)
    require(a['strict']==data['manual_and_retained_feedback_strictly_later'])
    for label,value in a['eligible'].items():
        require(value==a['different_id'].get(label,0)+a['no_separate_id'].get(label,0))
        require(value>=a['overlap'].get(label,0))
        require(a['different_id'].get(label,0)>=a['two_different_ids'].get(label,0))


if __name__=='__main__':
    original()
    rows = regenerate()
    external()
    bounds = {v:frontier(rows,v) for v in ('history','blind','fixed','free')}
    require(all(v['max_with_budgets']<=254 for v in bounds.values()))
    verify_or_write('frontier414.json',bounds)
    extra = {kind:{v:frontier(rows,v,kind) for v in ('history','fixed','all_signals')}
             for kind in (None,*KINDS)}
    extra['combined'] = extra.pop(None)
    # The per-class 5% allowance permits sacrificing up to three routine
    # targets in this subset, although every observation is a conflicting pair.
    require(extra['shared']['all_signals']['max_with_budgets']<=3)
    require(extra['combined']['all_signals']['max_with_budgets']<=254)
    verify_or_write('groups414.json',extra)
    print(bounds,extra)
