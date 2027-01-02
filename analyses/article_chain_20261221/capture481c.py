"""Equal observed length on matched R06 histories. Same-thread task handoff."""
import asyncio
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import json
import sqlite3
import sys
from time import perf_counter_ns as now

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture481a import fit,Prefix,require,seal_digest,commit,load,join
from capture470 import series
from capture471 import cases
from phase_slot481c import LoopService, ORDER, ALPHABET

RULES=ORDER[2:]
COLS=(0,0,1,2)
LIMIT=250_000_000


def pairs(smoke):
    count=0
    for key,row,streams in series(False):
        if key[0]!='r06':
            continue
        for seq,role in zip(streams,('legit','agent'),strict=True):
            require(all(x[5]==role for x in seq))
        stages,items=cases(row,streams)
        lines=[''.join(o for o,k,_ in line) for line,ts in items]
        labels=[ts for line,ts in items]
        raw=(stages,labels)
        for k,(q,i,kind,j) in enumerate(join(lines,raw)[0],1):
            t,target=stages[k]
            require(q==target)
            if kind!='prior':
                yield (q,kind or 'miss',None)
                continue
            command=lines[1][i]
            require(command==lines[0][j] and labels[0][j][1]==0 and 1<=q<=5)
            require(labels[1][i][1]==q and labels[0][j][0]<labels[1][i][0])
            lag=labels[1][i][0]-t
            require(0<=lag<0.25)
            yield (q,kind,(command,lines[0][:j],lines[1][:i],round(lag*1e9)))
            count+=1
            if smoke and count==4:
                return


def profile(model,past):
    state=Prefix()
    for op in past:
        _,state=model.step(state,op)
    return {op:model.step(state,op)[0][:3] for op in sorted(ALPHABET)}


async def capture(smoke):
    model=fit()
    rng=Random(948104 if smoke else 48104)
    records,pins,ticks=[],[],[]
    with LoopService() as service:
        for q,kind,item in pairs(smoke):
            times=[]
            if item is None:
                record=(q,kind,None)
            else:
                op,h0,h1,lag=item
                n=min(len(h0),len(h1))
                trimmed=(h0[len(h0)-n:],h1[len(h1)-n:])
                require(len(trimmed[0])==len(trimmed[1])==n)
                full=[profile(model,h)[op] for h in (h0,h1)]
                flip=rng.randrange(2)
                ms=now()
                grid=tuple(profile(model,h) for h in trimmed[::1-2*flip])
                setup=now()-ms
                value=rng.randrange(1,10**9)
                outputs=[]
                for first in rng.sample((0,1),2):
                    order=rng.sample(ORDER,len(ORDER))
                    logic,clock=await service.run(first,op,value,grid,order)
                    require(logic['values']==dict.fromkeys(ORDER,value))
                    require(logic['winner']==first and logic['reader']==1-first)
                    require(set(logic['masks'])==set(RULES))
                    require(set(clock)==set(ORDER))
                    for m,c in zip(RULES,COLS,strict=True):
                        which=first if m=='first' else 1-first
                        require(logic['masks'][m]==grid[which][op][c])
                    outputs.append((order,logic))
                    times.append(clock)
                times.append(setup)
                record=(q,kind,(item,flip,full,grid,outputs))
            records.append((record,times))
            pins.append(seal_digest(record))
            ticks.append(seal_digest(times))
    return records,pins,ticks


def quant(v):
    x=sorted(v)
    return [len(x),x[0],x[(len(x)-1)//2],x[(len(x)*95-1)//100],x[-1]]


def score(records,pins,ticks):
    counts,old,by,paired,contrast=(defaultdict(Counter) for _ in range(5))
    ns=defaultdict(list)
    for (row,clocks),pin,tick in zip(records,pins,ticks,strict=True):
        require(seal_digest(row)==pin and seal_digest(clocks)==tick)
        q,kind,data=row
        c=counts['q'+str(q)]
        c[kind]+=1
        if data is None:
            continue
        (op,h0,h1,lag),flip,full,grid,outputs=data
        n=min(len(h0),len(h1))
        tied=h0[len(h0)-n:]==h1[len(h1)-n:]
        c.update(longer=int(len(h0)>len(h1)),equal=int(len(h0)==len(h1)),
                 shorter=int(len(h0)<len(h1)),identical=int(tied),empty=int(n==0))
        ns['setup'].append(clocks[-1])
        ns['archive_registration'].append(lag)
        for j,r in enumerate(RULES[1:]):
            a,b=(line[j] for line in full)
            old[f'{r}/q{q}'].update(n=1,h=int(a==1 and b==1<<q),e=int(not a&1 or not b&(1<<q)))
        results={m:[] for m in RULES}
        for (order,logic),time in zip(outputs,clocks[:2],strict=True):
            truth=0 if logic['reader']==flip else q
            control=[time[r] for r in ORDER[:2]]
            local=min(t['edge']-t['take'] for t in control)
            route=min(t['edge']-t['begin'] for t in control)
            ns['control_local'].append(local)
            ns['control_route'].append(route)
            last=-1
            for m in order:
                t=time[m]
                require(last<=t['begin']<=t['take']<=t['issued']<=t['edge']<=t['committed'])
                last=t['committed']
                if m in ORDER[:2]:
                    continue
                issue=t['issued']
                a,b=issue-t['begin'],issue-t['take']
                ns['elapsed_'+m].append(a)
                ns['choice_'+m].append(b)
                mask=logic['masks'][m]
                hit=mask==1<<truth
                err=not mask&(1<<truth)
                before=issue<t['edge'] and a<LIMIT
                fast=before and b<local
                early=before and a<route
                result=dict(h=hit,e=err,own=hit and before,local=hit and fast,
                            route=hit and early,strict=hit and fast and early)
                results[m].append(result)
                by[f'{m}/q{truth}'].update(n=1,**{k:int(v) for k,v in result.items()},
                           before=int(before),equal_local=int(b==local),equal_route=int(a==route))
            for m in ('local','local_joint'):
                u=results[m][-1]
                v=results['local9'][-1]
                contrast[f'{m}/q{truth}'].update(n=1,gain=int(u['h'] and not v['h']),
                    loss=int(v['h'] and not u['h']),fixed=int(v['e'] and not u['e']),
                    harm=int(u['e'] and not v['e']),sg=int(u['strict'] and not v['strict']),
                    sl=int(v['strict'] and not u['strict']))
        for m,(a,b) in results.items():
            joint={k:int(a[k] or b[k] if k=='e' else a[k] and b[k]) for k in a}
            require(not (tied and joint['h']))
            z=paired[f'{m}/q{q}']
            z.update(n=1,**joint)
            z['gain']+=int(joint['h'] and not all(s['h'] for s in results['local9']))
            z['loss']+=int(not joint['h'] and all(s['h'] for s in results['local9']))
            z['sg']+=int(joint['strict'] and not all(s['strict'] for s in results['local9']))
            z['sl']+=int(not joint['strict'] and all(s['strict'] for s in results['local9']))
    return dict(counts=counts,full=old,by=by,paired=paired,contrast=contrast,
                ns={k:quant(v) for k,v in ns.items()})


def audit(d):
    require(d['seal']==load('seal481c.json'))
    baseline=load('results481a.json')
    require(sum(v['prior'] for v in d['counts'].values() if 'prior' in v)==1802)
    require(sum(v.get('miss',0) for v in d['counts'].values())==686)
    require(d['counts']['q1']['new']==106)
    for rule,model in zip(RULES[1:],('defer','direct9','joint'),strict=True):
        for i in range(1,6):
            require(d['full'][f'{rule}/q{i}']==baseline['matched'][f'prior/{model}/q{i}'])
    for k in ('by','paired'):
        for m in RULES:
            rows=[v for key,v in d[k].items() if key.startswith(m+'/')]
            require(sum(v['n'] for v in rows)==(3604 if k=='by' else 1802))
            for v in rows:
                require(v['strict']<=min(v['local'],v['route'])<=max(v['local'],v['route'])
                        <=v['own']<=v['h']<=v['n']-v['e'])
    for key,v in d['paired'].items():
        ref=d['paired']['local9/'+key.split('/')[1]]
        require(v['h']==ref['h']+v['gain']-v['loss'])
        require(v['strict']==ref['strict']+v['sg']-v['sl'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results481c.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    name='seal481c.json'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    records,pins,ticks=asyncio.run(capture(smoke))
    seal={}
    if not smoke:
        meta=dict(rules=list(ORDER),clock=seal_digest(ticks),
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(pins)==2594 and seal['observations']==seal_digest(pins))
        require(meta['rules']==seal['rules'] and (not create or seal['clock']==meta['clock']))
    d=dict(seal=seal,**score(records,pins,ticks))
    if smoke:
        print('Technical check',len(records))
        return
    audit(d)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(d,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved)
    if create:
        require(saved==d)
    for section in ('counts','full'):
        require(saved[section]==d[section])
    for section in ('by','paired'):
        for k,row in d[section].items():
            require(all(row[f]==saved[section][k][f] for f in ('n','h','e')))
    print('481c: logical outcomes agree. Scheduling times can vary.')


if __name__=='__main__':
    main()
