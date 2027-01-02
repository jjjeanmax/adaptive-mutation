"""Neutral local calculations. Dynamic descendants and real cancellation.

The timeline oracle records writes independently of the notification policy.
The archive is used solely to construct symbol histories. No network calls.
"""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import asyncio
import json
import sqlite3
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture473 import Machine,build,require,load,seal_digest,commit
from capture467 import sources,pieces
from phase_route473 import Route
from phase_scope473b import Scope
from phase_source467c import Suffix

MODES=('normal','nested','cleanup','worker','mixed','outside')
POLICIES=('parent','group','scope','never')
RULES=('open','control','base','reset','instance','both','direct')
LIMIT=250_000_000


def receipt(x):
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('pragma temp_store=memory')
        db.create_function('stamp',0,now)
        db.execute('create table output(value integer, lower_ns integer)')
        db.execute('insert into output select ?*3+7, stamp()',(x,))
        db.commit()
        upper=now()
        y,lower=db.execute('select * from output').fetchone()
        require(y==3*x+7 and lower<=upper)
        return lower,upper,y


async def run_task(pool,mode,x):
    loop=asyncio.get_running_loop()
    trace={}
    completed=asyncio.Event()
    receipt_ready=asyncio.Event()
    ledger=[]
    initial=asyncio.Event()
    start=asyncio.Event()

    def accepted(who):
        require(who not in trace)
        trace[who]=now()
        if who=='scope':
            completed.set()

    owner=Scope(lambda _:accepted('scope'))

    def final():
        ledger.append(receipt(x))
        loop.call_soon_threadsafe(receipt_ready.set)

    def offload():
        loop.call_soon_threadsafe(start.set)
        time.sleep(0.018)
        final()

    async def leaf():
        await asyncio.sleep(0.003)
        final()

    async def continuation(tg):
        await initial.wait()
        tg.create_task(leaf())

    async def cleanup():
        try:
            start.set()
            await asyncio.Event().wait()
        finally:
            await leaf()

    async def await_external():
        if mode=='outside':
            await loop.run_in_executor(pool,offload)
        else:
            await owner.submit(pool,offload)

    async def initiate(tg):
        if mode=='normal':
            final()
        elif mode=='nested':
            tg.create_task(continuation(tg))
        else:
            job=tg.create_task(cleanup() if mode=='cleanup' else await_external())
            await start.wait()
            if mode=='mixed':
                # A different calculation through the same scheduler
                # finishes before the late receipt in normal operation.
                require(await owner.submit(pool,lambda:x+1)==x+1)
            job.cancel()

    async with asyncio.TaskGroup() as tg:
        await tg.create_task(initiate(tg))
        accepted('parent')
        initial.set()
    accepted('group')
    owner.close_group()
    await asyncio.wait_for(completed.wait(),5)
    await asyncio.wait_for(receipt_ready.wait(),5)
    require(len(ledger)==1 and owner.retired)
    lower,upper,total=ledger[0]
    require(trace['parent']<=trace['group']<=trace['scope'])
    return (trace,lower,upper,total)


def sample_cases(rows,small):
    for src in ('r04','r05'):
        train=[line for k,line in rows if k[0]!=src]
        models=[Machine(build(train,direct=v)[0]) for v in (False,True)]
        simple=Suffix(train)
        b=pieces([line for k,line in rows if k[0]==src])
        routine=[]
        for p in b[0]:
            for i in range(len(p)-5):
                seq=''.join(op for op,_ in p[i:i+6])
                if seq[:2]=='GO' and seq[2] in 'CDX' and seq[3:]=='HJR':
                    routine.append(seq)
        for block in range(1 if small else 24):
            rng=Random(f'473b/{src}/{block}/{small}')
            for mode in rng.sample(MODES,len(MODES)):
                first=rng.choice([p for p in b[1] if p[0][0] in 'CDX'])
                active=[]
                for q in range(1,6):
                    part=first if q==1 else rng.choice(b[q])
                    length=rng.randint(1,8) if q!=5 else 1
                    active.extend((q,op) for op,_ in part[:length])
                ordinary=[(0,c) for c in rng.choice(routine)]
                for old in rng.sample([ordinary,active],2):
                    yield models,simple,src,mode,block,old,rng


def issue(db,observers,op,dest,new,rng):
    order=rng.sample(RULES,len(RULES))
    answers={}
    times={}
    for rule in order:
        actor=observers.get(rule)
        start=now()
        mask=63 if actor is None else actor.begin(op,dest,new=new)
        issued=now()-start
        read=now()-start
        v,=db.execute('select amount from sample where k=1').fetchone()
        require(v==7 and 0<=issued<=read)
        if actor is not None:
            actor.finish(None)
        answers[rule]=mask
        times[rule]=issued,read
    return (op,dest,new,order,answers),times


def observers(models,prefix):
    states={}
    for rule in RULES[2:]:
        a=Route(models[int(rule=='direct')],rule)
        for op in prefix:
            a.begin(op,None if op=='G' else 'a')
            a.finish(None)
        states[rule]=a
    return states


async def execute(small,db,pool):
    data,pins,ticks=[],[],[]
    db.executescript('create table sample(k integer primary key,amount integer);'
                     'insert into sample values(1,7);')
    for models,simple,src,mode,block,old,rng in sample_cases(sources(),small):
        obs=observers(models,'')
        prefix=''.join(op for _,op in old)
        prior=simple.mask(prefix[-6:-1])
        require(prefix[-1]=='R')
        rows,clocks=[],[]
        def event(tag,q,op,dest='a',new=False):
            rec,t=issue(db,obs,op,None if op=='G' else dest,new,rng)
            rows.append((tag,q,rec))
            clocks.append(t)
        for i,(q,op) in enumerate(old):
            event('entry' if i==0 or old[i-1][0]!=q else 'other',q,op)
        x=rng.randrange(1,1<<25)
        trace,lower,upper,total=await run_task(pool,mode,x)
        require(total==3*x+7 and set(trace)==set(POLICIES[:-1]))
        retired = 'scope' in trace and trace['scope']<=now()
        # New jobs are compared only after the actual receipt and retirement.
        # Each replay sees exactly the same completed prehistory, independently.
        symbol=rng.choice('CDX')
        for view in rng.sample(('visible','partial'),2):
            for dest in rng.sample(('a','b'),2):
                for role in rng.sample((0,1),2):
                    obs=observers(models,prefix)
                    intro=('GO' if role==0 else 'G') if view=='visible' else ''
                    for i,op in enumerate(intro):
                        event('intro',0,op,dest,retired and i==0)
                    event(view,role,symbol,dest,retired and not intro)
        logical=(src,mode,block,old[-1][0],prior,total,rows)
        timing=(trace,lower,upper,clocks)
        data.append((logical,timing))
        pins.append(seal_digest(logical))
        ticks.append(seal_digest(timing))
    return data,pins,ticks

def score(data,pins,ticks):
    retire,phase,pairs,readouts=(defaultdict(Counter) for _ in range(4))
    for (logical,timing),p,c in zip(data,pins,ticks,strict=True):
        require((seal_digest(logical),seal_digest(timing))==(p,c))
        src,mode,block,previous,prior,total,rows=logical
        trace,lower,upper,clocks=timing
        for pol in POLICIES:
            t=trace.get(pol)
            v=retire[mode+'/'+pol]
            v.update(n=1)
            if t is None:
                v.update(missing=1)
            elif t<lower:
                v.update(early=1)
            elif t<upper:
                v.update(unclear=1)
            elif t<lower+LIMIT:
                v.update(ok=1)
            else:
                v.update(late=1)
        joint=defaultdict(list)
        for (tag,q,(op,dest,new,order,answers)),ts in zip(rows,clocks,strict=True):
            for r,m in answers.items():
                target=1<<q
                h,e=m==target,not m&target
                issued,read=ts[r]
                early=issued<min(read,ts['open'][1],ts['control'][1],LIMIT)
                k='/'.join((src,tag,r,str(q)))
                phase[k].update(n=1,h=int(h),e=int(e),strict=int(h and early),
                                h250=int(h and issued<LIMIT))
                if tag in ('visible','partial'):
                    joint[tag+'/'+dest+'/'+r].append((q,h,e,h and early))
                if op=='R':
                    readouts[r+'/'+str(q)].update(n=1,hold=int(m==32))
            if op=='R':
                require(previous==q)
                readouts['suffix/'+str(q)].update(n=1,hold=int(prior==32))
        for k,items in joint.items():
            require(sorted(a[0] for a in items)==[0,1])
            pairs[k].update(n=1,h=int(all(a[1] for a in items)),
                            e=int(any(a[2] for a in items)),strict=int(all(a[3] for a in items)))
    return dict(retire=retire,phase=phase,pairs=pairs,readouts=readouts)


def audit(doc,n):
    for k,v in doc['retire'].items():
        require(v['n']==n//6 and sum(v.values())==v['n']*2)
    require(len(doc['retire'])==len(MODES)*len(POLICIES))
    for k,v in doc['phase'].items():
        require(0<=v['strict']<=v['h250']<=v['h']<=v['n']-v['e'])
    for k,v in doc['pairs'].items():
        require(0<=v['strict']<=v['h']<=v['n']-v['e'] and v['n']==n)
    for k,v in doc['readouts'].items():
        require(v['n']==n//2)
    require(len(doc['pairs'])==len(RULES)*4)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results473b.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal473b.json'))
        audit(saved,576)
        return
    if create:
        require(not result.exists() and not (HERE/'seal473b.json').exists())
    with closing(sqlite3.connect(':memory:')) as db, ThreadPoolExecutor(3) as pool:
        data,pins,ticks=asyncio.run(execute(smoke,db,pool))
    seal = {}
    if not smoke:
        meta=dict(rules=list(RULES),modes=list(MODES),policies=list(POLICIES),
                  clock=seal_digest(ticks),python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal = commit(pins, meta, 'seal473b.json') if create else load('seal473b.json')
        require(seal['blocks']==len(pins)==576 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==meta[k] for k in ('rules','modes','policies')))
    doc = dict(seal=seal,**score(data,pins,ticks))
    audit(doc,len(data))
    if smoke:
        print('technical traces passed',len(data))
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(result.name)
    audit(saved,576)
    require(saved['readouts']==doc['readouts'])
    for group in ('phase','pairs'):
        def logical(rows):
            return {k:(r['n'],r['h'],r['e']) for k,r in rows.items()}
        require(logical(saved[group])==logical(doc[group]))
    print('All logical estimates match. Wall times and retirement races cannot be replayed.')


if __name__ == '__main__':
    main()
