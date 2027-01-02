"""An ordinary local work queue. No network, enforcement or release of raw data."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from random import Random
import json
import sqlite3
import sys
from time import perf_counter_ns as now

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture481a import fit,Prefix,require,seal_digest,commit,load
from capture470 import series
from capture471 import cases
from phase_claim481b import Race,ORDER,MODES

N=96
LIMIT=250_000_000
KINDS=('different','same')
R=ORDER[2:]


def pools():
    groups=defaultdict(list)
    for key,row,lines in series(False):
        src=key[0]
        if src=='r06':
            continue
        require(src in ('r04','r05') and key[1] in ('validation','test'))
        _,items=cases(row,lines)
        for events,labels in items:
            ops=''.join(o for o,code,flag in events)
            require(len(ops)==len(labels))
            groups[src].append((ops,[q for t,q in labels]))
    return groups


def examples(smoke):
    groups=pools()
    for source,src in enumerate(('r04','r05')):
        rng=Random((948102 if smoke else 48102)+source)
        parts=defaultdict(list)
        ordinary=defaultdict(list)
        for ops,labels in groups[src]:
            for q,grp in groupby(range(len(labels)),lambda i:labels[i]):
                block=list(grp)
                part=ops[block[0]:block[-1]+1]
                parts[q].append(part)
                if q==0:
                    for i in block:
                        ordinary[ops[i]].append((ops,i))
        require(set(parts)==set(range(6)))
        for b in range(1 if smoke else N):
            def fragment(q):
                s=rng.choice(parts[q])
                size=rng.randint(1,min(8,len(s)))
                pos=rng.randrange(len(s)-size+1)
                return s[pos:pos+size]
            h=fragment(0)
            for q in range(1,6):
                step=fragment(q)
                op=step[0]
                line,i=rng.choice(ordinary[op])
                hist=(line[:i],h)
                duplicate=rng.choice(hist)
                value=rng.randrange(1,1000000000)
                for kind in KINDS:
                    pair=hist if kind=='different' else (duplicate,duplicate)
                    for mode in rng.sample(MODES,len(MODES)):
                        flip=rng.randrange(2)
                        layout=pair[::-1] if flip else pair
                        yield (src,b,q,kind,mode,flip,op,layout,value,rng.sample(ORDER,len(ORDER)))
                h+=step


def prepare(model,history):
    state=Prefix()
    for op in history:
        state=model.step(state,op)[1]
    return state


def capture(smoke):
    model=fit()
    records,pins,ticks,plans=[],[],[],[]
    with Race() as race:
        for plan in examples(smoke):
            src,b,q,kind,mode,flip,op,layout,value,order=plan
            # The observer takes only completed symbols and the current operation.
            states=[prepare(model,h) for h in layout]
            begin=now()
            profiles=tuple(zip(*(model.step(p,op)[0][:3] for p in states),strict=True))
            prepared=now()
            logical,t=race.run(mode,value,*profiles,order)
            t.update(begin=begin,prepared=prepared)
            planpin=seal_digest((plan,profiles))
            pins.append(seal_digest((planpin,logical)))
            plans.append(planpin)
            ticks.append(seal_digest(t))
            records.append((plan,profiles,logical,t))
    require(len(records)==(1 if smoke else N)*100)
    return records,pins,ticks,plans


def verify_row(row):
    plan,profiles,out,t=row
    src,b,q,kind,mode,flip,op,layout,value,order=plan
    first,reader=out['winner'],out['reader']
    owner,local=out['owner'],out['local']
    require(reader in (0,1) and first==(reader if mode=='keep' else 1-reader))
    require(owner=={'lost':None,'silent':first,'outside':first}.get(mode,reader))
    require(local==(None if mode=='outside' else reader))
    require(out['values']==dict.fromkeys(ORDER,value))
    require(set(out['masks'])==set(R) and list(t['steps'])==order)
    stamps=[t[k] for k in ('begin','prepared','release','claim')]
    if mode=='keep':
        require(t['return'] is None and t['claim']==t['take'])
    else:
        stamps.append(t['return'])
    stamps.extend((t['take'],t['ready']))
    for m in order:
        stamps.extend(t['steps'][m])
    require(stamps==sorted(stamps))
    if kind=='same':
        require(layout[0]==layout[1] and all(x==y for x,y in profiles))
    for j,m in enumerate(R):
        pair=profiles[max(j-2,0)%3]
        pos=(first,None,owner,owner,owner,local,local,local)[j]
        expected=pair[0]|pair[1] if pos is None else pair[pos]
        require(out['masks'][m]==expected)
    return q if reader!=flip else 0

def score(records,pins,ticks,plans):
    by=defaultdict(Counter)
    assignments=defaultdict(Counter)
    comparisons=defaultdict(Counter)
    clock=defaultdict(list)
    for row,pin,tick,planpin in zip(records,pins,ticks,plans,strict=True):
        plan,profiles,out,t=row
        require(seal_digest((plan,profiles))==planpin and seal_digest((planpin,out))==pin
                and seal_digest(t)==tick)
        label=verify_row(row)
        goal=1<<label
        src,b,q,kind,mode,flip,op,layout,value,order=plan
        key=f'{kind}/{mode}'
        r=out['reader']
        assignments[key].update(n=1,reader1=r,active=int(label>0),
            identical=int(layout[0]==layout[1]),receipts=len(ORDER),
            stale=int(out['owner'] is not None and out['owner']!=r),
            unknown=int(out['owner'] is None),missing_local=int(out['local'] is None))
        control=min(t['steps'][m][2]-t['steps'][m][0] for m in ORDER[:2])
        for a,z in [('begin','prepared'),('begin','release'),('release','take'),('take','ready')]:
            clock[f'{mode}/{a}_{z}'].append(t[z]-t[a])
        clock[f'{mode}/control'].append(control)
        results={}
        for m in R:
            mask=out['masks'][m]
            h=mask==goal
            e=not mask&goal
            s,issued,edge,_=t['steps'][m]
            own=(issued<edge and issued-t['begin']<LIMIT)
            fast=own and issued-s<control
            lead=order[0]==m
            results[m]=(h,e,h and fast)
            if lead:
                clock[f'{mode}/first_received'].append(issued-t['begin'])
            clock[f'{mode}/choose_{m}'].append(issued-s)
            by[f'{key}/{m}/q{label}'].update(
                n=1,h=int(h),e=int(e),own=int(h and own),strict=int(h and fast),
                lead=int(lead),early=int(lead and h and fast),
                first_read=int(issued<min(step[2] for step in t['steps'].values()) and h and own),
                same_clock=int(issued==edge),faster=int(fast),before=int(own))
        for a,z in [('first','local'),('current','local'),('local9','local'),
                    ('local','local_joint'),('local9','local_joint'),('direct9','local9')]:
            x,y=results[a],results[z]
            comparisons[f'{key}/{a}/{z}/q{label}'].update(n=1,
                gain=int(y[0] and not x[0]),loss=int(x[0] and not y[0]),
                fixed=int(x[1] and not y[1]),harm=int(y[1] and not x[1]),
                strict_gain=int(y[2] and not x[2]),strict_loss=int(x[2] and not y[2]))
    def stats(x):
        x=sorted(x)
        return [len(x),x[0],x[(len(x)-1)//2],x[(len(x)*95-1)//100],x[-1]]
    return dict(by=by,assignments=assignments,comparisons=comparisons,
                ns={k:stats(v) for k,v in clock.items()})


def audit(d,n):
    for k,row in d['assignments'].items():
        kind,mode=k.split('/')
        size=10*n
        require(row['n']==size and row['receipts']==size*len(ORDER))
        require(row['stale']==size*(mode in ('silent','outside')))
        require(row['unknown']==size*(mode=='lost') and row['missing_local']==size*(mode=='outside'))
        if kind=='same':
            require(row['identical']==size)
        for m in R:
            r=Counter()
            for q in range(6):
                x=d['by'].get(f'{k}/{m}/q{q}',Counter())
                r.update(x)
                if x:
                    require(0<=x['early']<=x['strict']<=x['own']<=x['h']<=x['n']-x['e'])
                    require(x['early']<=x['lead'] and x['first_read']<=x['lead'])
                    require(x['before']>=x['own'] and x['faster']>=x['strict'])
                    require(x['n']==d['by'][f'{k}/first/q{q}']['n'])
            require(r['n']==size)
    require(len(d['assignments'])==10)
    for key,c in d['comparisons'].items():
        kind,mode,a,z,q=key.split('/')
        x,y=(d['by'][f'{kind}/{mode}/{m}/{q}'] for m in (a,z))
        require(c['n']==x['n']==y['n'] and y['h']-x['h']==c['gain']-c['loss'])
        require(y['e']-x['e']==c['harm']-c['fixed'])
        require(y['strict']-x['strict']==c['strict_gain']-c['strict_loss'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results481b.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    name='seal481b.json'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load(name))
        audit(saved,N)
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    records,pins,ticks,plans=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(ORDER),modes=list(MODES),kinds=list(KINDS),n=N,
                  plan=seal_digest(plans),clock=seal_digest(ticks),
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(pins) and (not create or seal['observations']==seal_digest(pins)))
        require(all(meta[k]==seal[k] for k in ('rules','modes','kinds','n','plan')))
        require(not create or seal['clock']==seal_digest(ticks))
    doc=dict(seal=seal,**score(records,pins,ticks,plans))
    audit(doc,1 if smoke else N)
    if smoke:
        print('Technical check',len(records))
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved,N)
    require(saved['seal']==seal)
    if create:
        require(saved==doc)
    print('481b inputs and candidate masks match. Worker selection and time vary.')


if __name__=='__main__':
    main()
