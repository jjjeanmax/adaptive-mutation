"""Passive two-job trial. Local numbers, in-memory reader, no network."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
from queue import SimpleQueue
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture489a as main
from capture489a import commit, load, require, seal_digest
from phase_stream490 import Stream

SEAL, FILE = 'seal490b.json','results490b.json'
METHODS = ('joint','profile','simple')
ORDERS = ('GOC'*4,'GO'+'C'*10)
PATTERNS = ('regular','series')
GOALS = ('routine','compare')
BOUNDARIES = ('seen','lost')
N = 8
BOUND = 250_000_000
TARGET = (3,6,9,12)


def schedule(smoke):
    rng = Random(490820 if smoke else 49082)
    for block in range(1 if smoke else N):
        work = list(product(range(2),repeat=5))
        rng.shuffle(work)
        values = tuple(tuple(rng.randrange(8) for _ in range(12)) for _ in range(2))
        refs = (rng.randrange(8),rng.randrange(8))
        for case in work:
            first = (block//4 + sum(case)) % 2
            yield block, case, values, refs, (first,1-first)


def observe(queue, models):
    stream = None
    masks, times = [], []
    while True:
        message = queue.get()
        if message == '':
            return masks,times
        if message is None:
            stream = Stream(models)
        elif type(message) is str:
            masks.append(stream.issue(message))
            times.append(now())
        else:
            stream.finish(message)


def reader():
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.executescript('''
    PRAGMA temp_store=MEMORY;
    CREATE TABLE job(id INTEGER PRIMARY KEY, compare_value INTEGER, ref INTEGER);
    CREATE TABLE input(job INTEGER, pos INTEGER, x INTEGER, PRIMARY KEY(job,pos));
    CREATE TABLE result(job INTEGER, pos INTEGER, y INTEGER, PRIMARY KEY(job,pos));
    CREATE TRIGGER record AFTER INSERT ON input BEGIN
      INSERT INTO result
      SELECT id,new.pos,CASE compare_value WHEN 1 THEN new.x=ref ELSE (new.x+ref)%2 END
      FROM job WHERE id=new.job;
    END;
    ''')
    return db


def begin(db, task, program, reference):
    db.execute('INSERT INTO job VALUES (?,?,?)',(task,program,reference))


def accept(db, task, pos, number):
    at = now()
    db.execute('INSERT INTO input VALUES (?,?,?)',(task,pos,number))
    return at,now()


def outcomes(db):
    try:
        return db.execute('SELECT j.id,j.compare_value,j.ref,i.pos,i.x,r.y FROM job j '
            'JOIN input i ON i.job=j.id JOIN result r ON (r.job,r.pos)=(i.job,i.pos) '
            'ORDER BY j.id,i.pos').fetchall()
    finally:
        db.close()


def run(sink, monitor, case, values, refs, models):
    previous, first_goal, pattern, goal, lost = case
    db = sink.submit(reader).result()
    arrivals = []
    if models is not None:
        events = SimpleQueue()
        publication = monitor.submit(observe,events,models)
    try:
        for task,(style,program) in enumerate(((previous,first_goal),(pattern,goal))):
            slot = opened = None
            order = ORDERS[style]
            started = now()
            if models is not None and (not task or not lost):
                events.put(None)
            sink.submit(begin,db,task,program,refs[task]).result()
            for pos,op in enumerate(order,1):
                request = now()
                if models is not None:
                    events.put(op)
                if op == 'G':
                    slot = task
                elif op == 'O':
                    opened = values[slot]
                else:
                    x = opened[pos-1]
                if models is not None:
                    events.put(200)
                if op == 'C':
                    read, done = sink.submit(accept,db,task,pos,x).result()
                    arrivals.append((task,pos,started,request,read,done))
    finally:
        if models is not None:
            events.put('')
    forecasts = publication.result() if models is not None else ([],[])
    return arrivals, forecasts, sink.submit(outcomes,db).result()


def capture(models,smoke):
    rows = []
    with ThreadPoolExecutor(1) as sink, ThreadPoolExecutor(1) as monitor:
        # Both executor threads are running before the first case.
        sink.submit(now).result()
        monitor.submit(now).result()
        for block,case,values,refs,order in schedule(smoke):
            pair = [None,None]
            for active in order:
                pair[active] = run(sink, monitor, case, values, refs, models if active else None)
            rows.append((block,case,values,refs,order,pair))
    return rows


def timing(active,control,stamp):
    _,_,t,s,r,end = active
    _,_,u,v,w,finish = control
    require(t<=s<=r<=end and u<=v<=w<=finish and s<=stamp)
    own = stamp < r and stamp-s < BOUND
    matched = own and stamp-s < w-v
    strict = matched and stamp-t < w-u
    return int(own),int(matched),int(strict),stamp-s,r-s,w-v,stamp-t,r-t,w-u


def rate(mask,truth,ready):
    h = int(mask == truth)
    e = int(not mask & truth)
    d = dict(n=1,h=h,e=e,uncertain=1-h-e)
    for tag,ok in zip(('own','matched','strict'),ready[:3],strict=True):
        d[tag] = ok
        d[tag+'_h'] = ok*h
        d[tag+'_e'] = ok*e
    return d


def compare(counts,x,y):
    counts['n'] += 1
    for name in ('h','e','own_h','own_e','strict_h','strict_e'):
        counts[name+'_added'] += int(y[name]>x[name])
        counts[name+'_removed'] += int(y[name]<x[name])


def score(rows,smoke):
    totals,paired,clock = defaultdict(Counter),defaultdict(Counter),defaultdict(list)
    predictions, points = {}, {}
    jobs = Counter()
    for row,spec in zip(rows,schedule(smoke),strict=True):
        require(row[:5] == spec)
        block,case,values,refs,order,pair = row
        previous,first_goal,pattern,goal,lost = case
        controls,blank,control_receipts = pair[0]
        arrivals,(masks,stamps),receipts = pair[1]
        require(blank == ([],[]) and len(masks)==len(stamps)==24)
        require(all(len(m)==3 and all(0<x<64 for x in m) for m in masks))
        require(stamps == sorted(stamps))
        key = previous,pattern,lost
        require(predictions.setdefault(key,masks)==masks)
        expected = []
        for task,(style,g) in enumerate(((previous,first_goal),(pattern,goal))):
            for pos,op in enumerate(ORDERS[style],1):
                if op=='C':
                    x,b = values[task][pos-1],refs[task]
                    expected.append((task,g,b,pos,x,int(x==b) if g else (x^b)&1))
        require(control_receipts == receipts == expected)
        jobs.update(pairs=1,assignments=4,receipts=2*len(expected),active_first=order[0])
        for active,control,answer in zip(arrivals,controls,receipts,strict=True):
            task,g,_,pos,_,_ = answer
            require(active[:2]==control[:2]==(task,pos))
            index = 12*task+pos-1
            require(stamps[index] >= active[3])
            if not task or pos not in TARGET:
                continue
            timed = timing(active,control,stamps[index])
            truth = 1 << (3*g)
            for window in (('all','first') if pos==3 else ('all',)):
                prefix = '/'.join((BOUNDARIES[lost],PATTERNS[pattern],GOALS[g],window))
                clock[prefix].append(timed[3:])
                for method,mask in zip(METHODS,masks[index],strict=True):
                    r = rate(mask,truth,timed)
                    totals[prefix+'/'+method].update(r)
                    points[(block,previous,first_goal,pattern,g,lost,pos,method)] = r
    require(len(points)==len(rows)*len(METHODS)*len(TARGET))
    for (b,p,f,s,g,l,i,m),y in points.items():
        for window in (('all','first') if i==3 else ('all',)):
            prefix = GOALS[g]+'/'+window+'/'
            if s:
                compare(paired['pattern/'+BOUNDARIES[l]+'/'+prefix+m],
                        points[b,p,f,0,g,l,i,m],y)
            if l:
                compare(paired['lost/'+PATTERNS[s]+'/'+prefix+m],
                        points[b,p,f,s,g,0,i,m],y)
            if m!='simple':
                compare(paired['method/'+BOUNDARIES[l]+'/'+PATTERNS[s]+'/'+prefix+m],
                        points[b,p,f,s,g,l,i,'simple'],y)
    names = ('issue','read','control','job_issue','job_read','job_control')
    def summary(xs):
        ys = sorted(xs)
        return [ys[(len(ys)-1)//2],ys[(95*len(ys)-1)//100],ys[-1]]
    durations = {k:dict(zip(names,map(summary,zip(*v)),strict=True)) for k,v in clock.items()}
    return dict(jobs=jobs,totals=totals,paired=paired,durations_ns=durations)


def audit(doc,blocks):
    jobs = doc['jobs']
    require(jobs['pairs']==blocks*32 and jobs['assignments']==4*jobs['pairs']
            and jobs['receipts']==28*jobs['pairs'] and jobs['active_first']*2==jobs['pairs'])
    data = doc['totals']
    require(len(data)==48 and len(doc['durations_ns'])==16 and len(doc['paired'])==80)
    for key,r in data.items():
        require(r['n']==r['h']+r['e']+r['uncertain']==blocks*(4 if '/first/' in key else 16))
        for suffix,limit in (('',r['n']),('_h',r['h']),('_e',r['e'])):
            require(0<=r['strict'+suffix]<=r['matched'+suffix]<=r['own'+suffix]<=limit)
        if '/routine/' in key:
            other=data[key.replace('/routine/','/compare/')]
            require(r['h']<=other['e'] and other['h']<=r['e'])
    for key,r in doc['paired'].items():
        kind,arm,*parts = key.split('/')
        if kind=='pattern':
            keys = [[arm,v]+parts for v in PATTERNS]
        elif kind=='lost':
            keys = [[v,arm]+parts for v in BOUNDARIES]
        else:
            keys = [[arm]+parts[:-1]+[v] for v in ('simple',parts[-1])]
        x,y = (data['/'.join(k)] for k in keys)
        require(x['n']==r['n']==y['n'])
        for name in ('h','e','own_h','own_e','strict_h','strict_e'):
            require(y[name]-x[name]==r[name+'_added']-r[name+'_removed'])
    for series in doc['durations_ns'].values():
        require(all(0<=lo<=mid<=hi for lo,mid,hi in series.values()))


if __name__ == '__main__':
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke']))
    action = sys.argv[1]
    if action=='--audit':
        doc=load(FILE)
        require(doc['seal']==load(SEAL) and doc['seal']['blocks']==N*32)
        audit(doc,N)
        print('490B aggregates checked')
    else:
        smoke = action=='--smoke'
        require(smoke or (not (HERE/FILE).exists() and not (HERE/SEAL).exists()))
        models,training = main.fit()
        require(training==load('seal489a.json')['training'])
        started = now()
        rows = capture(models,smoke)
        elapsed = now()-started
        if not smoke:
            seal=commit(rows,dict(training=training,methods=list(METHODS),elapsed_ns=elapsed),SEAL)
            require(seal['observations']==seal_digest(rows))
        result = score(rows,smoke)
        audit(result,1 if smoke else N)
        if smoke:
            print('Technical block verified',len(rows),'pairs',elapsed,'ns')
        else:
            with (HERE/FILE).open('x',encoding='utf8',newline='\n') as f:
                json.dump(dict(seal=seal,**result),f,sort_keys=True,separators=(',',':'))
                f.write('\n')
            print('490B results checked')
