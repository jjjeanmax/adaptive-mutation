"""First operations at a local receiver. Public outputs contain aggregates only."""
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now
import numpy as np

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture479d import (Gap, Probe, Consensus, sources, models, commit, seal_digest,
                         load, require)
from capture476d import cases, series
from phase_region480b import Regions

VIEWS=('linear','stride','reverse','copy','same')
SENSORS=('blind','bounds','exact','cells')
FITS=('phase','direct')
CHANNELS=('full','none','ask')
RULES=tuple(product(FITS,CHANNELS))
ORDER=tuple(product(SENSORS,range(len(RULES))))
LIMIT=250_000_000


def train():
    rows=models()
    train_lines=[line for _,line in sources()]
    return [(Gap(rows[i],rows[j],train_lines),Probe(rows[j]))
            for i,j in ((0,1),(-2,-1))]


def estimates(tables,line,requests):
    """Emit for all requested (index, symbol) before consuming the actual response.

    The lookahead here concerns which old prefixes need replay. Answering a
    hypothetical request cannot update the actual stream.
    """
    import copy
    states=[]
    for base,probe in tables:
        states.extend((base.start('carry'),base.start('defer'),Consensus(base,probe)))
    prior=None
    def issue(observers,op):
        masks,questions=[],[]
        for n,r in enumerate(observers):
            key=r.question(op) if n%3==2 else None
            if key is not None:
                require(prior is not None)
                mask=r.begin(op,prior==key)
            else:
                mask=r.begin(op)
            masks.append(mask)
            questions.append(int(key is not None))
        return masks,questions

    result={}
    for i in range(len(line)+1):
        for op in sorted(requests.get(i,())):
            forks=[copy.copy(x) for x in states]
            for r in forks[2::3]:
                r.base=copy.copy(r.base)
                r.probe=copy.copy(r.probe)
            result[i,op]=issue(forks,op)
        if i==len(line):
            break
        op,prior_code=line[i]
        answer=issue(states,op)
        if (i,op) in result:
            require(result[i,op]==answer)
        for n,cursor in enumerate(states):
            cursor.finish(prior_code if n%3==0 else None)
        prior=prior_code
    return result


def cohort(tables,smoke):
    count=0
    for key,row,lines in series(False):
        if key[0]!='r06':
            continue
        stages,items=cases(row,lines)
        starts=[t for t,q in stages]
        by=defaultdict(list)
        for i,((a,_,_),(t,q)) in enumerate(zip(*items[0],strict=True)):
            require(q==0)
            by[a].append((t,i))
        first={}
        for i,(t,q) in enumerate(items[1][1]):
            b=bisect_right(starts,t)-1
            require(b>=0 and q==stages[b][1])
            first.setdefault(b,i)
        scheduled=[]
        requests=[defaultdict(set),defaultdict(set)]
        ordinary=[t for t,_ in items[0][1]]
        for k,(t,q) in enumerate(stages[1:],1):
            if k not in first:
                yield (count,k,q,'missing',None,None)
                continue
            j=first[k]
            stamp=items[1][1][j][0]
            if q==0:
                yield (count,k,q,'late' if stamp>=t+.25 else 'early',None,None)
                continue
            require(t<=stamp<t+.25)
            op=items[1][0][j][0]
            at=bisect_right(by[op],(stamp,-1))
            if at:
                i=by[op][at-1][1]
                kind='prior'
                require(ordinary[i]<stamp)
            else:
                i=bisect_right(ordinary,stamp)
                while i and ordinary[i-1]>=stamp:
                    i-=1
                kind='new'
            require(not i or ordinary[i-1]<stamp)
            requests[0][i].add(op)
            requests[1][j].add(op)
            scheduled.append((k,q,kind,i,j,op))
        if scheduled:
            responses=[estimates(tables,[(o,c) for o,c,_ in items[u][0]],requests[u])
                       for u in range(2)]
            for k,q,kind,i,j,op in scheduled:
                yield (count,k,q,kind,op,(responses[0][i,op],responses[1][j,op]))
        count+=1
    require(count==216)


def trial(view,x,masks,slot,order):
    """No phase, role, outcome or future operation is available to this code."""
    all_cells=np.zeros(128,dtype=np.uint8)
    if view=='linear':
        parts=(all_cells[:64],all_cells[64:])
    else:
        parts=(all_cells[::2],all_cells[1::2])
    scratch=np.zeros(64,dtype=np.uint8)
    out=scratch if view=='copy' else parts[slot][::-1 if view=='reverse' else 1]
    source=(x,)
    before=now()
    reg=Regions(*parts)
    setup=now()-before
    control=[]
    answers=[None]*len(ORDER)
    durations=[None]*len(ORDER)
    box=[None]
    for index in order:
        scratch.fill(0)
        all_cells.fill(0)
        box[0]=None
        if index<0:
            start=now()
            edge=now()
            control.append(edge-start)
        else:
            method,model=ORDER[index]
            pair=masks[model]
            start=now()
            box[0]=reg.estimate(out,method,pair)
            accepted=now()
            edge=now()
        value=source[0]
        out.fill(value)
        if view=='copy':
            np.copyto(parts[slot],out)
        actual=tuple(int(p[0]) for p in parts)
        require(value!=0 and sorted(actual)==[0,value] and actual[slot]==value
                and all(np.all(p==val) for p,val in zip(parts,actual,strict=True)))
        if index>=0:
            answers[index]=box[0]
            durations[index]=(accepted-start,edge-start)
    require(len(control)==2 and None not in answers and None not in durations)
    return answers,(control,setup,durations)


def capture(smoke):
    tables=train()
    rng=Random('480b/smoke' if smoke else '480b/main')
    pins,records,ticks=[],[],[]
    archive=defaultdict(Counter)
    pairs=0
    for case,k,q,kind,op,data in cohort(tables,smoke):
        archive['q'+str(q)][kind]+=1
        if data is None:
            continue
        pairs+=1
        x=rng.randrange(1,256)
        slot=rng.randrange(2)
        for view in rng.sample(VIEWS,len(VIEWS)):
            source=data
            if view=='same':
                original=rng.choice(data)
                source=(original,original)
            placed=(source[slot],source[1-slot])
            masks=list(zip(placed[0][0],placed[1][0],strict=True))
            queries=list(zip(placed[0][1],placed[1][1],strict=True))
            order=rng.sample((0,1),2)
            result,timing=[],[]
            for side in order:
                plan=rng.sample(range(-2,len(ORDER)),len(ORDER)+2)
                answer,stamp=trial(view,x,masks,slot^side,plan)
                result.append((side,answer))
                timing.append(stamp)
            rec=(case,k,q,kind,op,view,x,slot,masks,queries,result)
            pins.append(seal_digest(rec))
            ticks.append(seal_digest(timing))
            records.append((rec,timing))
        if smoke and pairs==3:
            break
    require(0<pairs<=3 if smoke else pairs==1908)
    return pins,ticks,records,dict(archive)


def score(pins,ticks,records):
    by,pairs,comparison=(defaultdict(Counter) for _ in range(3))
    for pin,tick,(rec,timing) in zip(pins,ticks,records,strict=True):
        require(pin==seal_digest(rec) and tick==seal_digest(timing))
        case,k,q,kind,op,view,x,slot,masks,queries,results=rec
        require(q in range(1,6) and sorted(r[0] for r in results)==[0,1])
        paired=defaultdict(list)
        for (side,answers),(controls,setup,dt) in zip(results,timing,strict=True):
            i=side^slot
            truth=q if side else 0
            comparison_rows={}
            for (method,j),(who,mask),(d,edge) in zip(ORDER,answers,dt,strict=True):
                fit,channel=RULES[j]
                linked=(method!='blind' and view!='copy'
                        and (method!='bounds' or view=='linear'))
                require(who==(1<<i if linked else 3))
                require(mask==(masks[j][i] if linked else masks[j][0]|masks[j][1]))
                h,e=mask==1<<truth,not mask&(1<<truth)
                require(0<=d<=edge and setup>=0 and min(controls)>=0)
                usable=d<edge and d<LIMIT
                fast=usable and d<min(controls)
                cold=fast and d+setup<min(*controls,LIMIT)
                key='/'.join([kind,view,method,fit,channel])
                row=by[key+f'/q{truth}']
                row.update(n=1,h=int(h),e=int(e),linked=int(linked),
                           own=int(h and usable),early=int(fast),strict=int(h and fast),
                           cold=int(cold and h),ns=d,setup_ns=setup,
                           questions=sum(queries[j]))
                paired[key].append((h,e,usable,fast,cold))
                if view=='stride' and method=='cells':
                    comparison_rows[fit,channel]=h,e
            if view!='stride':
                continue
            require(len(comparison_rows)==len(RULES))
            for channel in CHANNELS:
                a,b=(comparison_rows[fit,channel] for fit in FITS)
                comparison[f'{kind}/{channel}/q{truth}'].update(
                    n=1,gain=int(a[0] and not b[0]),loss=int(b[0] and not a[0]),
                    fixed=int(b[1] and not a[1]),harm=int(a[1] and not b[1]))
        for key,rows in paired.items():
            require(len(rows)==2)
            h,e,own,fast,cold=zip(*rows)
            pairs[key+f'/q{q}'].update(n=1,h=int(all(h)),e=int(any(e)),
                own=int(all(h) and all(own)),strict=int(all(h) and all(fast)),
                cold=int(all(h) and all(cold)))
    return dict(by=by,pairs=pairs,comparison=comparison)


def audit(d,smoke=False):
    a=d['archive']
    if smoke:
        return
    require(a['q0']=={'late':636,'missing':42})
    require(sum(sum(row.values()) for row in a.values())==2594)
    require(a['q1']=={'prior':773,'new':106})
    require([a[f'q{q}']['prior'] for q in range(2,6)]==[519,293,151,66])
    require(len(d['by'])==len(d['pairs'])+len(VIEWS)*len(ORDER)*2)
    require(len(d['pairs'])==len(VIEWS)*len(ORDER)*6)
    require(len(d['comparison'])==24)
    for section in ('by','pairs'):
        for k,r in d[section].items():
            kind,v,m,f,c,q=k.split('/')
            n=a[q][kind] if q!='q0' else sum(y.get(kind,0) for y in a.values())
            require(r['n']==n and r['h']+r['e']<=n)
            require(0<=r['cold']<=r['strict']<=r['own']<=r['h']<=n)
            if section=='by':
                require(r['questions']==0 if c!='ask' else r['questions']<=n*2)
                if v=='copy' or m=='blind' or (m=='bounds' and v!='linear'):
                    require(r['linked']==0)
                else:
                    require(r['linked']==n)
            elif v in ('same','copy') or m=='blind' or (m=='bounds' and v!='linear'):
                require(r['h']==0)
    # Ask reproduces the original 479d first estimates on
    # every observed non-routine transition. Missing windows remain missing.
    for q in range(1,6):
        prior=load('results479d.json')['entry'][f'r06/none/ask/q{q}']
        linked=[d['by'][f'{s}/stride/cells/phase/ask/q{q}']
                for s in ('prior','new') if s in a[f'q{q}']]
        require(sum(t['h'] for t in linked)==prior.get('h250',0))
        require(sum(t['e'] for t in linked)==prior.get('e250',0))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results480b.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    name='seal480b.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load(name))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    pins,ticks,records,archive=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=[list(r) for r in RULES],views=list(VIEWS),sensors=list(SENSORS),
                  clock=seal_digest(ticks),python=sys.version.split()[0],numpy=np.__version__)
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(pins)==9540 and seal['observations']==seal_digest(pins))
        require(all(meta[k]==seal[k] for k in ('rules','views','sensors')))
        require(not create or meta['clock']==seal['clock'])
    doc=dict(seal=seal,archive=archive,**score(pins,ticks,records))
    audit(doc,smoke)
    if smoke:
        print('Technical check',len(records))
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved)
    require(saved['seal']==seal and saved['archive']==archive and saved['comparison']==doc['comparison'])
    for section in ('by','pairs'):
        keys=('n','h','e','linked','questions') if section=='by' else ('n','h','e')
        for k,r in doc[section].items():
            require(all(saved[section][k][f]==r[f] for f in keys))
    print('480b logical outcomes match. Latencies are execution specific.')


if __name__=='__main__':
    main()
