"""Local generation reuse and prefix-only phase prediction. No network."""
import asyncio
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
from queue import Queue
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now, sleep

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture473 import commit, load, require, seal_digest, Machine, build, sources
from phase_drain476b import Dedicated, Receiver
from phase_scope473b import Scope
from phase_source467c import Suffix

SOURCES=('r04','r05')
MODES=('normal','tracked','bypass','queue','nested','outside')
POLICIES=('group','tracked','drain')
VIEWS=('natural','matched')
RULES=('phase','direct')
BASE=('open','control')
LIMIT=250_000_000
N=12


def receipt(x):
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('CREATE TABLE result(value INTEGER)')
        db.execute('INSERT INTO result VALUES (?)',(3*x+7,))
        lower=now()
        db.commit()
        upper=now()
        value,=db.execute('SELECT value FROM result').fetchone()
        require(value==3*x+7)
        return lower,upper,value


def collect(mail,receivers,current):
    stamps={}
    for _ in POLICIES:
        name,key,sent=mail.get(timeout=10)
        r=receivers[name]
        arrived=r.receive(key)
        require(name not in stamps and arrived is not None and sent<=arrived)
        require(r.receive(key) is None and not r.retained(key) and r.retained(current[name]))
        stamps[name]=(sent,arrived)
    return stamps


def prepare(machine,history):
    state=machine.start()
    for op in history:
        state.begin(op)
        state.finish(None)
    return state


def read(state,simple,tail,order,source):
    masks,stamps={},{}
    for name in order:
        start=now()
        if name=='phase':
            masks[name]=state.begin('R')
        elif name=='direct':
            masks[name]=simple.mask(tail)
        issued=now()
        before=now()
        value=source[0]
        require(value==source[0] and start<=issued<=before)
        stamps[name]=(start,issued,before)
    state.finish(None)
    return masks,stamps


async def trial(mode,state,simple,tail,order,x,listener,supervisor,external):
    loop=asyncio.get_running_loop()
    owners={p:Receiver() for p in POLICIES}
    old={p:r.enroll() for p,r in owners.items()}
    pool=Dedicated()
    mail=Queue()
    started=asyncio.Event()
    initiated=asyncio.Event()
    written=asyncio.Event()
    ledger=[]
    source={0:x}

    def send(name):
        mail.put((name,old[name],now()))

    scope=Scope(lambda _:send('tracked'))

    def finish():
        ledger.append(receipt(x))
        loop.call_soon_threadsafe(written.set)

    def delayed():
        loop.call_soon_threadsafe(started.set)
        sleep(.008)
        finish()

    def blocker():
        loop.call_soon_threadsafe(started.set)
        sleep(.008)

    async def nested():
        await initiated.wait()
        pool.pool.submit(delayed)
        await started.wait()

    async def initiate(group):
        if mode=='normal':
            await scope.submit(pool.pool,finish)
        elif mode=='nested':
            group.create_task(nested())
        elif mode=='queue':
            pool.pool.submit(blocker)
            pool.pool.submit(finish)
            await started.wait()
        else:
            dest=external if mode=='outside' else pool.pool
            work=(scope.submit(dest,delayed) if mode=='tracked'
                  else loop.run_in_executor(dest,delayed))
            await started.wait()
            # Only cancel the wait, never discard queued results.
            work.cancel()

    with pool.pool:
        async with asyncio.TaskGroup() as group:
            await group.create_task(initiate(group))
            initiated.set()
        # Both generations are present before the first notice. The new
        # registration is not removed until delivery has been checked.
        current={p:r.enroll() for p,r in owners.items()}
        receiver=listener.submit(collect,mail,owners,current)
        send('group')
        scope.close_group()
        drained=supervisor.submit(pool.drain,lambda:send('drain'))
        masks,clocks=read(state,simple,tail,order,source)
        await asyncio.gather(asyncio.wrap_future(drained),written.wait())
        times=await asyncio.wrap_future(receiver)
        require(scope.retired and len(ledger)==1 and set(times)==set(POLICIES))
        require(all(r.retained(current[p]) and not r.retained(old[p]) for p,r in owners.items()))
        low,high,amount=ledger[0]
        require(low<=high and amount==3*x+7)
        return (masks,amount),(low,high,times,clocks)


def prefixes(lines):
    result={0:[],5:[]}
    for line in lines:
        history=''
        for op,_,q in line:
            if op=='R' and q in result and history.endswith('HJ'):
                result[q].append(history)
            history=(history+op)[-32:]
    return result


async def execute(smoke,listener,supervisor,external):
    rows=sources()
    records,pins,ticks=[],[],[]
    support={}
    for src in SOURCES:
        train=[line for k,line in rows if k[0]!=src]
        machine=Machine(build(train)[0])
        simple=Suffix(train)
        pool=prefixes(line for k,line in rows if k[0]==src)
        support[src]=[len(pool[q]) for q in (0,5)]
        for b in range(1 if smoke else N):
            rng=Random(f'476b/{src}/{smoke}/{b}')
            design=[(m,v) for m in MODES for v in VIEWS]
            rng.shuffle(design)
            for mode,view in design:
                x=rng.randrange(1,1<<25)
                histories={q:rng.choice(pool[q]) for q in (0,5)}
                if view=='matched':
                    history=histories[rng.choice((0,5))]
                    histories={0:history,5:history}
                pair,timing=[],[]
                for q in rng.sample((0,5),2):
                    h=histories[q]
                    order=rng.sample(BASE+RULES,4)
                    answer,stamp=await asyncio.wait_for(trial(
                        mode,prepare(machine,h),simple,h[-5:],order,x,
                        listener,supervisor,external),15)
                    pair.append((q,h,order,answer))
                    timing.append(stamp)
                logical=(src,b,mode,view,x,pair)
                records.append((logical,timing))
                pins.append(seal_digest(logical))
                ticks.append(seal_digest(timing))
    return records,pins,ticks,support


def score(records,pins,ticks):
    retire,phase,pairs,both=(defaultdict(Counter) for _ in range(4))
    for (logical,timing),pin,tick in zip(records,pins,ticks,strict=True):
        require(seal_digest(logical)==pin and seal_digest(timing)==tick)
        src,_,mode,view,x,pair=logical
        require(sorted(item[0] for item in pair)==[0,5])
        if view=='matched':
            require(pair[0][1]==pair[1][1] and pair[0][3]==pair[1][3])
        joint=defaultdict(list)
        for (q,h,order,(answers,value)),(lo,hi,stamps,clocks) in zip(pair,timing,strict=True):
            require(value==3*x+7 and h.endswith('HJ') and set(order)==set(BASE+RULES))
            for name,(sent,received) in stamps.items():
                r=retire[mode+'/'+name]
                result=('early' if received<lo else 'unclear' if received<hi else
                        'ok' if received<lo+LIMIT else 'late')
                r.update(n=1,retained=1,duplicate_rejected=1,transport_ns=received-sent,
                         sent_before=int(sent<lo),before_new=int(received<clocks[order[0]][0]),
                         after_new=int(received>clocks[order[-1]][2]))
                r[result]+=1
            controls=[clocks[p][2]-clocks[p][0] for p in BASE]
            for name,mask in answers.items():
                key=f'{src}/{view}/{name}'
                start,issued,before=clocks[name]
                hit,err=mask==1<<q,not mask&(1<<q)
                early=issued-start<min(*controls,LIMIT,before-start)
                phase[key+'/'+str(q)].update(n=1,h=int(hit),e=int(err),early=int(early),
                    own=int(hit and issued<before),h250=int(hit and issued-start<LIMIT),
                    strict=int(hit and early),cost_ns=issued-start,
                    concurrent=int(before<lo))
                joint[key].append((hit,err,hit and early))
                for policy,(_,received) in stamps.items():
                    timely=hi<=received<lo+LIMIT
                    both[f'{mode}/{view}/{name}/{policy}/{q}'].update(
                        n=1,retired=int(timely),h=int(hit),e=int(err),
                        coupled=int(hit and timely),strict=int(hit and timely and early),
                        overlap=int(hit and timely and before<lo),
                        first=int(hit and timely and received<start))
        for key,items in joint.items():
            require(len(items)==2)
            pairs[key].update(n=1,h=int(all(x[0] for x in items)),
                              e=int(any(x[1] for x in items)),strict=int(all(x[2] for x in items)))
    return dict(retire=retire,phase=phase,pairs=pairs,both=both)


def audit(d,n):
    require(len(d['retire'])==len(MODES)*len(POLICIES))
    for mode in MODES:
        for p in POLICIES:
            x=Counter(d['retire'][mode+'/'+p])
            require(x['n']==n*8==x['retained']==x['duplicate_rejected'])
            require(x['n']==sum(x[f] for f in ('ok','early','unclear','late')))
            require(0<=x['before_new']+x['after_new']<=x['n'] and x['transport_ns']>=0)
            if p=='drain' and mode!='outside':
                require(x['sent_before']==x['early']==x['unclear']==0)
    require(len(d['phase'])==16 and len(d['pairs'])==8 and len(d['both'])==144)
    for r in d['both'].values():
        require(r['n']==n*2 and r['strict']<=r['coupled']<=min(r['h'],r['retired']))
        require(r['first']+r['overlap']<=r['coupled'] and r['h']+r['e']<=r['n'])
    for k,p in d['pairs'].items():
        rows=[d['phase'][k+'/'+q] for q in '05']
        require(p['n']==n*6 and p['strict']<=p['h']<=p['n']-p['e'])
        if '/matched/' in k:
            require(p['h']==0)
        for r in rows:
            require(r['n']==p['n'] and r['h']<=r['n']-r['e'])
            require(0<=r['strict']<=min(r['h250'],r['own'],r['early']))
            require(max(r['h250'],r['own'])<=r['h'] and p['strict']<=r['strict'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--audit'],['--smoke']))
    action=sys.argv[1]
    target=HERE/'results476b.json'
    name='seal476b.json'
    if action=='--audit':
        saved=load(target.name)
        require(saved['seal']==load(name))
        audit(saved,N)
        return
    smoke,create=action=='--smoke',action=='--collect'
    if create:
        require(not target.exists() and not (HERE/name).exists())
    with ThreadPoolExecutor(1) as listener, ThreadPoolExecutor(1) as supervisor, ThreadPoolExecutor(1) as external:
        records,pins,ticks,support=asyncio.run(execute(smoke,listener,supervisor,external))
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES),modes=list(MODES),policies=list(POLICIES),
                  views=list(VIEWS),support=support,clock=seal_digest(ticks),
                  python=sys.version.split()[0],sqlite=sqlite3.sqlite_version)
        seal=commit(pins,meta,name) if create else load(name)
        require(seal['blocks']==len(records)==N*24 and seal['observations']==seal_digest(pins))
        require(all(meta[k]==seal[k] for k in ('rules','modes','policies','views','support')))
    doc=dict(seal=seal,**score(records,pins,ticks))
    audit(doc,1 if smoke else N)
    if smoke:
        print('Technical pairs passed',len(records),support)
        return
    if create:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved=load(target.name)
    require(saved['seal']==seal)
    audit(saved,N)
    for section in ('phase','pairs'):
        def logical(tab):
            return {k:(r['n'],r['h'],r['e']) for k,r in tab.items()}
        require(logical(saved[section])==logical(doc[section]))
    print('All logical summaries reproduced. Original timing is not replayed.')


if __name__=='__main__':
    main()
