"""Exact replay of design frequencies without the estimator, data or SQLite."""
from collections import Counter,defaultdict
from copy import deepcopy
from itertools import product
from pathlib import Path
import os
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source,require
from verify470 import size,digest

REV = 'e1a51c2836c1d5853214fec7cc6fb28b4a99f942'
PROGRAM = 'dd167c8419c3e6e6baf41db0ac449679f12646df'
FP = 'e84cebf58e55c16d791d567459fb4d0d96540675a803d0477d859bca6351cda2'
CHANNELS = ('intact','missing','partial','stale')
ARMS = ['open','mirror','prefix','copy','single','joint','guard']
BITS = tuple(product((0,1),repeat=4))


def groups():
    # Build a truth table, compare binary labels encoded as 4-bit integers.
    flags = {s:int(sum(s[:2])==2 or sum(s[2:])==2) for s in BITS}
    for r,x in product(BITS,(0,1)):
        banks = [[],[]]
        for k in range(1,16):
            indices = [j for j in range(4) if (8>>j)&k]
            if any(r[j]!=x for j in indices):
                continue
            def flipped(js):
                return flags[tuple(v^int(j in js) for j,v in enumerate(r))]!=flags[r]
            active = flipped(indices)
            single = any(flipped([j]) for j in indices)
            banks[active].append((k,active,single))
        yield from ((r,x,u,v) for u,v in product(*banks))


def logical():
    by,pair,matched,feat,obs = (defaultdict(Counter) for _ in range(5))
    for ch in CHANNELS:
        for i,(r,x,a,b) in enumerate(groups()):
            visible = ch!='missing' and (ch!='partial' or i%4!=0)
            for style,(l,t) in zip(('aligned','reverse','both','neither'),
                                   ((a,b),(b,a),(b,b),(a,a)),strict=True):
                for hist in ('GO','OG','OO','GG'):
                    results = defaultdict(list)
                    for side,(k,dyn,single) in enumerate((l,t)):
                        event = (r,x,hist[side],k if visible else None)
                        obs[ch][event,side] += 1
                        prefix = 8 if hist[side]=='O' else 1
                        joint = (8 if dyn else 1) if visible else 63
                        out = [prefix,8 if visible else 63,
                               (8 if single else 1) if visible else 63,joint,prefix|joint]
                        for arm,code in zip(ARMS[2:],out,strict=True):
                            h,e = int(code==(1,8)[side]),int(code==(8,1)[side])
                            by[f'{ch}/{style}/{arm}/q{side*3}'].update(
                                n=1,h=h,e=e,ignored=3*int(ch=='stale' and arm!='prefix'))
                            results[arm].append((h,e))
                            if arm in ('copy','single','joint'):
                                yes = (code==8)==dyn
                                feat[f'{ch}/{arm}'].update(n=1,right=int(visible and yes),
                                            wrong=int(visible and not yes),unknown=int(not visible))
                    for arm,((h,e),(g,f)) in results.items():
                        value = dict(n=1,h=h*g,e=max(e,f))
                        pair[f'{ch}/{style}/{arm}'].update(value)
                        if ch=='intact':
                            matched[f'{hist}/{style}/{arm}'].update(value)
    return dict(by=by,paired=pair,matched=matched,features=feat),obs


def bound(hist):
    """Exact common H at simultaneous 5% E limits. All other masks can
    be widened to both classes at no cost. All groups are balanced.
    """
    a,b = [Counter({k:v for (k,y),v in hist.items() if y==side}) for side in (0,1)]
    require(a==b and sum(a.values())==2784,'role incidence')
    cap = sum(a.values())//20
    # Bit j of dp[i] marks attainable singleton masses i,j. One response
    # per entire group. Any selected mass is also an opposite exclusion.
    dp = [1]+[0]*cap
    mask = (1<<(cap+1))-1
    for n in a.values():
        dp = [(v | v<<n | (dp[i-n] if i>=n else 0)) & mask for i,v in enumerate(dp)]
    return len(a),cap,max(min(i,v.bit_length()-1) for i,v in enumerate(dp))


def validate(d,ref,seal):
    require(set(d)==set(ref)|{'seal','events','timing'} and d['seal']==seal,'schema')
    require(seal['program']==PROGRAM and seal['blocks']==11136 and seal['rules']==ARMS,'plan')
    require(d['events']=={ch:dict(jobs=5568,dynamic=2784,uses=38976) for ch in CHANNELS},'uses')
    fields = {'by':('own','strict'),'paired':('strict',),'matched':('strict',),'features':('timed',)}
    for t,table in ref.items():
        require(set(d[t])==set(table),t)
        for k,v in table.items():
            row = d[t][k]
            size(row,' '.join(list(v)+list(fields[t])),k)
            require(all(row[f]==n for f,n in v.items()),k)
            if t=='features':
                require(row['timed']<=row['right'],k)
            elif t=='by':
                require(row['strict']<=row['own']<=row['h'],k)
            else:
                require(row['strict']<=row['h'],k)
            if t=='paired':
                s,u=(d['by'][k+'/q'+q]['strict'] for q in '03')
                require(max(0,s+u-696)<=row['strict']<=min(s,u),k)
                if k.startswith('intact/'):
                    require(row['strict']==sum(m['strict'] for p,m in d['matched'].items()
                                           if p.endswith(k[6:])),k)
    require(set(d['timing'])=={r+('/edge' if i<2 else '/issue') for i,r in enumerate(ARMS)},'clock')
    for k,row in d['timing'].items():
        require(len(row)==5 and all(type(v) is int and v>0 for v in row)
                and row[0]==22272 and sorted(row[1:])==row[1:],k)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d = source('483b',REV,'coherent',extra=('capture483.py','@phase_prefix483.py',
               'capture467.py','capture482a.py','@phase_recency480c.py','@phase_scope467.py'))
    ref,obs = logical()
    validate(d,ref,d['seal'])
    n = 0
    for t,tab in ref.items():
        for k in sorted(tab)[:3]:
            for f in tab[k]:
                tmp = deepcopy(d)
                tmp[t][k][f] += 1
                try:
                    validate(tmp,ref,d['seal'])
                except ValueError:
                    n += 1
                else:
                    raise RuntimeError((t,k,f))
    require(digest(d)==FP,'altered result')
    print(n,'count alterations rejected. Groups, exclusion cap, exact common hits per role')
    for ch in CHANNELS:
        print(ch,*bound(obs[ch]))


if __name__=='__main__':
    main()
