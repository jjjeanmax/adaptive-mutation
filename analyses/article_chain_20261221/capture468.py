"""Local read admission, client retries and independently timestamped receipts.

A clock process releases opportunities. The source selects actual requests,
and a separate process reads the dummy value and records delivered copies.
No socket, real data, VM or external client. Only the scorer receives roles.
"""
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import multiprocessing as mp
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture467 import sources, require, commit, seal_digest, load, LIMIT, quantiles
from phase_source467c import train
from phase_release468 import RULES, Release


KINDS = ('separate','shared','reversed','missing','independent')
LOSS = ('full','fifth','none')
PACE = dict(light=80000, heavy=4000)
N = 8
WIDTH = 32
SLOTS = 3*WIDTH
WAIT = 15


def tasks(smoke):
    for n in range(1 if smoke else N):
        for kind in KINDS:
            rng = Random(f'468/pairs/{n}/{smoke}')
            profiles = (('GOCHJ',200), ('GOOCHJ',401),
                        ('GOCCCHJHJHJ',200), ('GOOCCCHJHJHJ',401))
            jobs, truth = [], []
            for p in range(WIDTH//2):
                assigned, other = rng.sample(range(1,10_000_000),2)
                ticket = rng.randrange(4)
                for rank,q in enumerate(rng.sample((0,5),2)):
                    twins = p < WIDTH//4
                    line, code = profiles[p%4 if twins else (p%2 + (2 if q==5 else 0)) ^ (2 if p in (12,15) else 0)]
                    h = [(op,code if i==1 else 200) for i,op in enumerate(line)]
                    intended = assigned if kind!='missing' else None
                    dest = other if ((kind=='separate' and q==5) or
                                     (kind=='reversed' and q==0)) else assigned
                    if kind=='independent':
                        dest = other if ticket & (1<<rank) else assigned
                    jobs.append((h,dest,intended))
                    truth.append((p,'twin' if twins else 'mixed',q))
            offers = sum((rng.sample(range(WIDTH),WIDTH) for _ in range(3)),[])
            jitter = [rng.randint(50,150) for _ in offers]
            for loss in rng.sample(LOSS,len(LOSS)) if not smoke else ['full']:
                masked = [([(o,None if loss=='none' or
                             (loss=='fifth' and j%5==n%5) else k)
                            for j,(o,k) in enumerate(h)],d,a) for h,d,a in jobs]
                for rate in rng.sample(list(PACE),2):
                    order = rng.sample(RULES,len(RULES))
                    due = [0]
                    for j in jitter[:-1]:
                        due.append(due[-1]+j*PACE[rate]//100)
                    yield (n,kind,loss,rate), masked, truth, offers, due, order


def ticker(pipe, ready, stamps):
    while True:
        due = pipe.recv()
        if due is None:
            return
        origin = now()
        for j,t in enumerate(due):
            while now()-origin < t:
                pass
            stamps[j] = now()
            ready.release()
        pipe.send(origin)


def receiver(pipe, posted, ids, destinations):
    with closing(sqlite3.connect(':memory:')) as db, closing(sqlite3.connect(':memory:')) as other:
        db.executescript('create table src(v integer); insert into src values(2187);'
                         'create table pending(id integer, who integer);')
        other.executescript('create table inbox(id integer primary key, who integer, v integer);'
                            'create table receipts(id integer primary key, who integer, v integer);'
                            'create trigger observed after insert on inbox begin '
                            'insert into receipts values(new.id,new.who,new.v); end;')
        while True:
            if pipe.recv() is None:
                return
            other.executescript('delete from inbox; delete from receipts;')
            ticks = {}
            pipe.send(True)
            for k in range(SLOTS+1):
                require(posted.acquire(timeout=WAIT))
                j = ids[k]
                if j == -1:
                    break
                db.execute('insert into pending values(?,?)',(j,destinations[k]))
                slot, who = db.execute('select * from pending').fetchone()
                gate = now()
                value = db.execute('select v from src').fetchone()[0]
                other.execute('insert into inbox values(?,?,?)',(slot,who,value))
                db.execute('delete from pending')
                ticks[j] = (gate, now())
            other.commit()
            pipe.send((ticks,other.execute('select * from receipts order by id').fetchall()))


class Rig:
    def __init__(self):
        ctx = mp.get_context('spawn')
        self.ready, self.posted = ctx.Semaphore(0),ctx.Semaphore(0)
        self.stamps = ctx.RawArray('q',SLOTS)
        self.ids = ctx.RawArray('i', SLOTS+1)
        self.destinations = ctx.RawArray('i', SLOTS)
        self.schedule, clock = ctx.Pipe()
        self.sink, service = ctx.Pipe()
        self.workers = [ctx.Process(target=ticker,args=(clock,self.ready,self.stamps)),
                        ctx.Process(target=receiver,args=(service,self.posted,self.ids,self.destinations))]
        for w in self.workers:
            w.start()

    def close(self):
        for p in (self.schedule,self.sink):
            p.send(None)
        for w in self.workers:
            w.join(timeout=WAIT)
            if w.is_alive():
                w.terminate()
                w.join()
            require(w.exitcode==0)

    def serve(self, tables, jobs, offers, due, rule, replay=None):
        lanes = [Release(tables,rule) for _ in jobs]
        for lane,(h,_,_) in zip(lanes,jobs,strict=True):
            for op,k in h:
                lane.observe(op,k)
        self.sink.send(True)
        require(self.sink.poll(WAIT) and self.sink.recv())
        ended, calls, ticks = set(), {}, {}
        posted = 0
        self.schedule.send(due)
        for j,i in enumerate(offers):
            require(self.ready.acquire(timeout=WAIT))
            if (i in ended if replay is None else j not in replay):
                continue
            start = now()
            _, dest, registered = jobs[i]
            mask, deny = lanes[i].issue(dest,registered)
            sent = now()
            if deny:
                # The local rejection is final for this attempt.
                calls[j] = mask, True
                applied = now()
            else:
                self.ids[posted], self.destinations[posted] = j,dest
                posted += 1
                applied = now()
                self.posted.release()
                ended.add(i)
                calls[j] = mask, False
            ticks[j] = self.stamps[j], start, sent, applied
        self.ids[posted] = -1
        self.posted.release()
        require(self.schedule.poll(WAIT) and self.sink.poll(WAIT))
        origin = self.schedule.recv()
        received, receipts = self.sink.recv()
        require(receipts==[(j,jobs[offers[j]][1],2187) for j,(_,d) in calls.items() if not d])
        require(sorted(received)==[j for j,_,_ in receipts])
        times = {}
        for j,(at,start,sent,applied) in ticks.items():
            gate,end = received.get(j,(None,applied))
            require(origin+due[j]<=at<=start<=sent<=applied<=end)
            require((gate is None and calls[j][1]) or
                    (gate is not None and not calls[j][1] and applied<=gate<=end))
            times[j] = tuple(t-origin if t is not None else None
                             for t in (at,start,sent,applied,gate,end))
        if replay is not None:
            # Include the time of the first call even when it was suppressed.
            times = {j:(*v,self.stamps[offers.index(offers[j])]-origin) for j,v in times.items()}
        return calls, receipts, times


def shadow(calls, turn):
    lower = turn*WIDTH
    if not any(lower<=j<lower+WIDTH for j in calls):
        return ()
    return tuple(j for j,(_,d) in calls.items()
                 if (j<lower and not d) or lower<=j<lower+WIDTH)


def capture(smoke):
    tables, sizes = train(a for _,a in sources())
    records, pins, clocks = [], [], []
    with closing(Rig()) as rig:
        for key,jobs,truth,offers,due,order in tasks(smoke):
            logs, times = {}, {}
            for r in order:
                calls, receipts, ticks = rig.serve(tables,jobs,offers,due,r)
                logs[r] = calls, receipts
                times[r] = ticks
            # Always score first reads against natural open controls.
            # On round k, replay actual earlier releases only, then pass all
            # offers of round k. Each lane is passed at most once.
            controls, checks, refs = {}, {}, {}
            for r in order:
                calls = logs[r][0]
                refs[r] = [dict(times['open']),dict(times['copy'])]
                for turn in (1,2):
                    signature = shadow(calls,turn)
                    if not signature:
                        continue
                    if signature not in controls:
                        trials = [rig.serve(tables,jobs,offers,due,ctrl,frozenset(signature))
                                  for ctrl in ('open','copy')]
                        require(all(tuple(x[0])==signature and len(x[1])==len(signature)
                                    for x in trials))
                        checks[str(signature)] = [x[1] for x in trials]
                        controls[signature] = trials[0][2],trials[1][2]
                    for dest, stamps in zip(refs[r],controls[signature],strict=True):
                        dest.update((j,v)
                                    for j,v in stamps.items() if j>=turn*WIDTH)
            require(logs['open']==logs['copy'] and len(logs['open'][0])==WIDTH)
            pins.append(seal_digest((key,jobs,truth,offers,due,order,logs,checks)))
            clocks.append(seal_digest((times,refs)))
            records.append((logs,times,refs))
    return records, pins, clocks, sizes


def timely(row, compared, first, plan, first_plan):
    at,start,sent,applied,gate,end = row
    own = end-plan<LIMIT and end-at<LIMIT and (gate is None or applied<gate)
    for c,baseline in compared:
        b,_,_,_,p,e = c[:6]
        if len(c)==7:
            baseline = c[6]
        own &= e-plan<LIMIT and e-b<LIMIT and applied-at<p-b and applied<p
        own &= e-baseline<LIMIT and e-first_plan<LIMIT and applied-first<p-baseline
    return own and end-first<LIMIT and end-first_plan<LIMIT


def score(records, pins, clocks, smoke):
    outcomes, strata, differences = defaultdict(Counter),defaultdict(Counter),defaultdict(Counter)
    waits = defaultdict(list)
    for task,record,pin,clock in zip(tasks(smoke),records,pins,clocks,strict=True):
        (n,kind,loss,rate), jobs, truth, offers, due, order = task
        logs, times, refs = record
        require(seal_digest((times,refs))==clock)
        checks = {}
        for r,(calls,_) in logs.items():
            for turn in (1,2):
                sig = shadow(calls,turn)
                if sig:
                    checks[str(sig)] = [[(j,jobs[offers[j]][1],2187) for j in sig]]*2
        require(pin == seal_digest(((n,kind,loss,rate),jobs,truth,offers,due,order,logs,checks)))
        ids = [[j for j,i in enumerate(offers) if i==slot] for slot in range(WIDTH)]
        for r in RULES:
            calls,receipts = logs[r]
            arr = {offers[j] for j,_,_ in receipts}
            require(len(arr)==len(receipts))
            for i,(p,group,q) in enumerate(truth):
                first = ids[i][0]
                seen = [j for j in ids[i] if j in calls]
                require(seen==ids[i][:len(seen)] and seen and (len(seen)==3 or i in arr))
                require(all(calls[j][1] for j in seen[:-1]) and (i in arr)!=calls[seen[-1]][1])
                ok, err, early = [], [], []
                for j in seen:
                    m,d = calls[j]
                    require(m in range(1,64) and d==(m==32))
                    row = times[r][j]
                    ok.append(int(m == 1<<q))
                    err.append(int(not m & (1<<q)))
                    early.append(timely(row,[(t[j],t[first][0]) for t in refs[r]],
                                        times[r][first][0],due[j],due[first]))
                    waits[f'{rate}/{r}'].append(row[3]-row[0])
                arrived = i in arr
                good = arrived == (q==0)
                detour = calls[first][1] and arrived
                metric = dict(n=1, attempts=len(seen), arrived=int(arrived), good=int(good),
                              first_block=int(calls[first][1]), later=int(detour),
                              h=ok[0], e=err[0], strict=int(early[0] and ok[0]),
                              all_h=sum(ok), all_e=sum(err),
                              all_strict=sum(a*b for a,b in zip(ok,early)),
                              timely_good=int(good and all(early)))
                outcomes[f'{kind}/{group}/{r}/q{q}'].update(metric)
                strata[f'{loss}/{rate}/{r}/q{q}'].update(metric)
                if i%2==0:
                    require(truth[i+1]==(p,group,5-q))
                    pair = (i in arr)==(q==0) and (i+1 in arr)==(q==5)
                    uses_binding = (r.startswith('with_') or r=='binding')
                    equal = (jobs[i]==jobs[i+1] if uses_binding else jobs[i][0]==jobs[i+1][0])
                    if equal:
                        require(not pair and [calls.get(j) for j in ids[i]] ==
                                [calls.get(j) for j in ids[i+1]])
                    differences[f'{kind}/{group}/{r}'].update(n=1,both=int(pair),same=int(equal))
    return dict(outcomes=outcomes, strata=strata, pairs=differences,
                wait_ns={k:quantiles(v) for k,v in waits.items()})


def audit(d, smoke=False):
    for table in ('outcomes','strata'):
        for key,row in d[table].items():
            n = row['n']
            require(row['arrived']==n-row['first_block']+row['later'])
            require(row['good']==(row['arrived'] if key.endswith('0') else n-row['arrived']))
            require(row['strict']<=row['h']<=n-row['e'] and row['timely_good']<=row['good'])
            require(row['all_strict']<=row['all_h']<=row['attempts']-row['all_e'])
            require(n+row['first_block']<=row['attempts']<=n+2*row['first_block'])
    for k,row in d['pairs'].items():
        a,b = (d['outcomes'][k+q]['good'] for q in ('/q0','/q5'))
        require(max(0,a+b-row['n'])<=row['both']<=min(a,b,row['n']-row['same']))
    for r in RULES:
        for q in ('q0','q5'):
            totals = [sum((Counter(v) for k,v in d[t].items() if k.endswith('/'+r+'/'+q)),Counter())
                      for t in ('outcomes','strata')]
            require(totals[0]==totals[1])
            require(totals[0]['n']==(1 if smoke else N*len(LOSS))*len(KINDS)*len(PACE)*WIDTH//2)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results468.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal468.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal468.json').exists())
    records, pins, times, sizes = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(rules=list(RULES),clock=seal_digest(times),states=sizes)
        seal = commit(pins, meta, 'seal468.json') if create else load('seal468.json')
        require(seal['blocks']==len(pins)==N*len(KINDS)*len(PACE)*len(LOSS))
        require(seal['observations']==seal_digest(pins))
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
    for table in ('outcomes','strata','pairs'):
        for tag,x in doc[table].items():
            for name in set(x)-{'strict','all_strict','timely_good'}:
                require(x[name]==saved[table][tag][name])
    print('All logical decisions and receipts match the seal.')


if __name__ == '__main__':
    main()
