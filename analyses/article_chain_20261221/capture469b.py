"""Local handoff, independent SQLite consumer and completion without another call."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now, sleep
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture467 import sources, require, commit, seal_digest, load, LIMIT, quantiles
from phase_pending467b import build
from phase_handoff469 import Machine
from phase_bridge469b import Bridge

CHANNELS = ('both','ack_lost','reader_down','neither')
KINDS = ('stable','moved','both','absent','later')
RULES = ('open','phase','need','joint','refresh')
N = 12
GAP = 0.270


def blocks(smoke):
    for n in range(1 if smoke else N):
        rng = Random(f'469b/{smoke}/{n}')
        ids = iter(rng.sample(range(10000, 900000), 200))
        jobs, truth = [], []
        for kind in KINDS:
            for p, line in enumerate(('GOCHJ','GOCCCHJHJHJ')):
                for q in rng.sample((0,5), 2):
                    # An ordinary sum may be waiting, absent or reassigned.
                    waiting = kind=='both' or (kind in ('stable','moved') and q==0) or (kind=='later' and q==5)
                    change = kind in ('moved','later') or (kind=='absent' and q==0)
                    jobs.append((next(ids),next(ids),next(ids),line,waiting,change,False))
                    truth.append((kind,p,q))
        for _ in range(4):
            jobs.append((next(ids),next(ids),next(ids),'GOCHJ',False,False,True))
            truth.append(('cancel',-1,-1))
        order = rng.sample(range(len(jobs)), len(jobs))
        yield n,[jobs[i] for i in order],[truth[i] for i in order],rng.sample(RULES,len(RULES))


def producer(table, db, jobs):
    # One sealed handoff manifest, with two distinct tickets per admission.
    with db:
        for slot,(old,other,ticket,line,*_) in enumerate(jobs):
            lane = table.start()
            for op in line:
                lane.begin(op)
                lane.finish(200)
            state, = lane.export()
            db.execute('insert into work values(?,?,?,?,?)',(slot,old,ticket,ticket+1000000,state))


def start_sum(db, slot, job):
    # The left term is materialized by the consumer before the right term arrives.
    db.execute('insert into subtotal select ?,?,sum(x) from terms',(slot,job))


def prepare(db, jobs):
    with db:
        for slot,(old,other,ticket,line,waiting,change,cancel) in enumerate(jobs):
            start_sum(db,slot,old if waiting else other)
            db.execute('insert into resolved values(?,?,?,?)',(slot,old,ticket,'complete'))
            db.execute('insert into resolved values(?,?,?,?)',(slot,other,ticket+1000000,'complete'))


def poll(sink, obs, closed, lock, ready, stop):
    # Independent sweep. No input from the retiring worker or the controller.
    seen = set()
    ready.set()
    while not stop.wait(0.002):
        with lock:
            rows = sink.execute('select * from resolved').fetchall()
        for row in rows:
            if row in seen:
                continue
            seen.add(row)
            slot,job,t,kind = row
            for ch in ('both','ack_lost'):
                with lock:
                    b = obs[slot][ch]
                    if b.observe((slot,job),t,kind):
                        closed[slot,ch] = now()


def run(table, jobs, rule, source, sink):
    times, signals, obs = [], [], []
    with ThreadPoolExecutor(max_workers=1) as first:
        first.submit(producer,table,source,jobs).result()
    # The new handler uses the manifest, not the old Python objects.
    with ThreadPoolExecutor(max_workers=2) as second:
        second.submit(prepare,sink,jobs).result()
        start = now()
        for slot,old,t1,t2,state in source.execute('select * from work order by slot'):
            key = slot,old
            replicas = {ch:Bridge(table,key,(state,)) for ch in CHANNELS}
            for bridge in replicas.values():
                for i,j,t,status in sink.execute('select * from resolved where slot=?',(slot,)):
                    require(not bridge.observe((i,j),t,status))
                require(not bridge.freeze(key,(t1,t2)))
            obs.append(replicas)
        ready,stop,lock = Event(),Event(),Lock()
        closed = {}
        reader = second.submit(poll,sink,obs,closed,lock,ready,stop)
        try:
            require(ready.wait(5))
            sleep(GAP)
            gap = now()-start
            require(gap>LIMIT)
            for slot,replicas in enumerate(obs):
                old,other,ticket,_,waiting,change,cancel = jobs[slot]
                key = slot,old
                t = ticket+1000000
                with lock:
                    active = all(not b.lane.closed for b in replicas.values())
                require(active)
                attempt = now()
                demand = mask = None
                if cancel:
                    deny = False
                    issued = applied = finished = attempt
                else:
                    with lock:
                        demand = sink.execute('select count(*) from subtotal where slot=? and job=?',key).fetchone()[0]
                        predictions = [b.begin(key,t,'R') for b in replicas.values()]
                        require(len(set(predictions))==1)
                        mask = predictions[0]
                        answer = (1 if demand else 32) if rule=='need' else mask
                        if rule=='joint':
                            answer = mask | (1 if demand else 32)
                        deny = rule!='open' and answer==32
                        issued = now()
                        if change:
                            with sink:
                                sink.execute('delete from subtotal where slot=?',(slot,))
                                start_sum(sink,slot,other if waiting else old)
                        if rule=='refresh':
                            # Right before service, after any reassignment.
                            answer = 1 if sink.execute('select count(*) from subtotal where slot=? and job=?',key).fetchone()[0] else 32
                            deny = answer==32
                            issued = now()
                        mask = None if rule=='open' else answer
                        applied = now()
                        if not deny:
                            value = source.execute('select x from resource').fetchone()[0]
                            with sink:
                                sink.execute('insert into inbox values(?,?,?)',(slot,old,value))
                        for b in replicas.values():
                            require(not b.finish(None))
                        finished = now()
                # Request terminal recording after the payload is finished.
                # Include final worker scheduling and the commit in the delay.
                def terminate(slot=slot,old=old,t=t,cancel=cancel):
                    with lock, sink:
                        sink.execute('insert into resolved values(?,?,?,?)',
                                     (slot,old,t,'cancelled' if cancel else 'complete'))
                    return slot,old,t,'cancelled' if cancel else 'complete'
                end = finished
                i,j,k,ack = second.submit(terminate).result()
                ack_key,ack_id = (i,j),k
                for ch in ('both','reader_down'):
                    with lock:
                        if replicas[ch].observe(ack_key,ack_id,ack):
                            closed[slot,ch] = now()
                with lock:
                    final_need = sink.execute('select count(*) from subtotal where slot=? and job=?',key).fetchone()[0]
                signals.append((demand,final_need,mask,deny,active))
                times.append((gap,issued-attempt,applied-attempt,finished-attempt,end))
            deadline = now()+LIMIT+20_000_000
            while now()<deadline:
                with lock:
                    if all((i,'ack_lost') in closed for i in range(len(jobs))):
                        break
                sleep(0.001)
        finally:
            stop.set()
        reader.result(timeout=5)
        for i,replicas in enumerate(obs):
            require(all(replicas[ch].lane.closed==((i,ch) in closed) for ch in CHANNELS))
            signals[i] += (tuple(ch for ch in CHANNELS if (i,ch) in closed),)
            end = times[i][-1]
            times[i] = times[i][:-1]+(tuple(closed.get((i,ch),end)-end for ch in CHANNELS),)
    receipts = sink.execute('select * from receipts order by slot').fetchall()
    results = sink.execute('select * from answers order by slot').fetchall()
    return (signals,receipts,results),times


def exercise(table, jobs, rule):
    with closing(sqlite3.connect(':memory:',check_same_thread=False)) as source, \
         closing(sqlite3.connect(':memory:',check_same_thread=False)) as sink:
        source.executescript("""
            create table work(slot integer primary key, job, first, last, state);
            create table resource(x); insert into resource values(19);
        """)
        sink.executescript("""
            create table terms(x); insert into terms values(2),(3),(4);
            create table subtotal(slot integer primary key, job, v);
            create table resolved(slot, job, ticket, kind, primary key(slot,job,ticket));
            create table inbox(slot integer primary key, job, v);
            create table receipts(slot integer primary key, job, v);
            create table answers(slot integer primary key, job, v);
            create trigger received after insert on inbox begin
                insert into receipts values(new.slot,new.job,new.v);
                insert into answers select slot,job,v+new.v from subtotal
                    where slot=new.slot and job=new.job;
            end;
        """)
        return run(table,jobs,rule,source,sink)


def capture(smoke):
    table = Machine(build([line for _,line in sources()])[0])
    records, pins, clocks = [], [], []
    for n,jobs,truth,order in blocks(smoke):
        observations, times = {}, {}
        for rule in order:
            observations[rule], times[rule] = exercise(table,jobs,rule)
        pins.append(seal_digest((n,jobs,truth,order,observations)))
        records.append(observations)
        clocks.append(times)
    return records,pins,clocks


def score(records, pins, clocks, smoke):
    measures, retired, pairs = defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    samples = defaultdict(list)
    for n,jobs,truth,order in blocks(smoke):
        require(pins[n]==seal_digest((n,jobs,truth,order,records[n])))
        for rule in order:
            signals, receipts, answers = records[n][rule]
            successes, benefits = {}, {}
            delivered = {i for i,_,_ in receipts}
            used = {i for i,_,_ in answers}
            require(len(receipts)==len(delivered) and len(answers)==len(used))
            require(all(jobs[i][0]==a and v==19 for i,a,v in receipts))
            require(all(jobs[i][0]==a and v==28 for i,a,v in answers))
            for i,(kind,profile,q) in enumerate(truth):
                demand,final,mask,deny,active,closed = signals[i]
                gap,issue,apply,finish,delays = clocks[n][rule][i]
                require(gap>LIMIT and active and 0<=issue<=apply<=finish)
                require((i in delivered)==(not deny and q>=0))
                require((i in used)==(i in delivered and bool(final)))
                for ch,delay in zip(CHANNELS,delays,strict=True):
                    require(delay>=0 and ((ch in closed)==(delay>0)))
                    r = retired[ch+('/cancel' if q<0 else '/read')]
                    r.update(n=1,active=int(active),closed=int(ch in closed),
                             timely=int(ch in closed and 0<=delay<=LIMIT))
                    if ch in closed:
                        samples['end/'+ch].append(delay)
                if q<0:
                    continue
                hit = mask==1<<q
                error = mask is not None and not mask & (1<<q)
                success = i in delivered if q==0 else i not in delivered
                successes[kind,profile,q] = success
                benefits[kind,profile,q] = i in used if q==0 else success
                for name in (kind,'all'):
                    measures[f'{name}/{rule}/q{q}'].update(
                        n=1,h=int(hit),e=int(error),local=int(hit and apply<=LIMIT),
                        demand=demand,final=final,changed=int(demand!=final),
                        delivered=int(i in delivered),used=int(i in used),ok=int(success))
                samples['apply/'+rule].append(apply)
                samples['finish/'+rule].append(finish)
            for kind in KINDS:
                for p in (0,1):
                    good = all(successes[kind,p,q] for q in (0,5))
                    benefit = all(benefits[kind,p,q] for q in (0,5))
                    for name in (kind,'all'):
                        pairs[f'{name}/{rule}'].update(n=1,both=int(good),useful=int(benefit))
    return dict(by=measures,pairs=pairs,end=retired,elapsed={k:quantiles(v) for k,v in samples.items()})


def audit(doc, smoke=False):
    n = 1 if smoke else N
    require(len(doc['by'])==2*len(RULES)*(len(KINDS)+1))
    for k,x in doc['by'].items():
        kind,rule,q = k.split('/')
        require(x['n']==n*2*(len(KINDS) if kind=='all' else 1))
        require(x['local']<=x['h']<=x['n']-x['e'] and x['used']<=x['delivered']<=x['n'])
        require(x['ok']==(x['delivered'] if q=='q0' else x['n']-x['delivered']))
        if rule=='open':
            require(x['h']==x['e']==0 and x['delivered']==x['n'])
    for k,x in doc['end'].items():
        require(x['n']==x['active']==n*len(RULES)*(4 if k.endswith('/cancel') else 20))
        require(x['timely']<=x['closed']<=x['n'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results469b.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal469b.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal469b.json').exists())
    records,pins,times = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(rules=list(RULES),clock=seal_digest(times),channels=list(CHANNELS))
        seal = commit(pins, meta, 'seal469b.json') if create else load('seal469b.json')
        require(seal['blocks']==len(pins)==N and seal['observations']==seal_digest(pins))
        require(not create or meta['clock']==seal['clock'])
    doc = dict(seal=seal,**score(records,pins,times,smoke))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(result.name)
    require(saved['seal']==seal)
    audit(saved)
    for table in ('by','end','pairs'):
        for tag,x in doc[table].items():
            for name in set(x)-{'local','timely'}:
                require(x[name]==saved[table][tag][name])
    print('Handoff replay passed.')


if __name__ == '__main__':
    main()
