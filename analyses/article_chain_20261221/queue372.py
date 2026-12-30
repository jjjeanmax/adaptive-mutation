"""One sequential worker, two local data operations. Read PLAN372B.md."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sys
from threading import Thread
from time import perf_counter_ns as now, sleep

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture372 import Frontier, require, commit, digest

DELAYS = (0,80,320)


def wait_until(limit):
    while True:
        remain = limit-now()
        if remain<=0:
            return
        sleep(remain/1e9)


def consumer(inbox,outbox):
    handles = {}
    inspected = {}
    while True:
        work = inbox.get()
        if work is None:
            return
        key,kind,data,limit,answer = work
        received = now()
        wait_until(limit)
        begun = now()
        if kind=='O':
            handles[key] = (data,data+1)
        elif kind=='D':
            inspected[key] = data.bit_length()
        finished = now()
        receipt = (inspected.pop(key,None),handles.pop(key,None))
        outbox.put((key,received,begun,finished,answer,receipt))


def trial(inbox,outbox,kind,data,delay,method,observe):
    key = object()
    if observe:
        lane = Frontier()
        lane.reply('G',200)
        lane.reply('D',401)
        lane.reply('G',200)
        note = lane.suspend()
    start = now()
    limit = start+delay*1_000_000
    if method=='late':
        wait_until(limit)
    # From here the immutable operation is committed for execution.
    item = (key,kind,data,limit)
    accepted = now()
    answer = note.at_dispatch(note,item[1]) if observe else None
    prepared = now()
    inbox.put((*item,answer))
    seen,received,begun,finished,delivered,receipt = outbox.get()
    require(seen is key and delivered==answer)
    require(start<=accepted<=prepared<=received<=begun<=finished and limit<=begun)
    return (start,accepted,prepared,received,begun,finished,delivered),receipt


def capture(repeats=12):
    rng = Random(37202)
    plan = list(product(range(repeats), DELAYS, ('early','late'), 'DO', (0,1)))
    rng.shuffle(plan)
    rows,refs = [],[]
    inbox,outbox = SimpleQueue(),SimpleQueue()
    thread = Thread(target=consumer,args=(inbox,outbox))
    thread.start()
    try:
        for i,(r,delay,method,kind,role) in enumerate(plan):
            data = 1900+r
            a = rng.randrange(2)
            pair = {}
            for obs in (a,1-a):
                pair[obs] = trial(inbox,outbox,kind,data,delay,method,obs)
            rows.append((r,delay,method,a,pair[0][0],pair[1][0]))
            refs.append((role,pair[0][1],pair[1][1]))
            if (i+1)%72==0:
                print(i+1,'pairs',flush=True)
    finally:
        inbox.put(None)
        thread.join()
    return rows,refs


def score(rows,refs,repeats=12):
    groups = defaultdict(lambda:defaultdict(Counter))
    counts = Counter()
    seen = defaultdict(dict)
    for i,((r,delay,m,a,c,x),(role,prior,actual)) in enumerate(zip(rows,refs,strict=True)):
        value = 1900+r
        choices = ((value.bit_length(),None),(None,(value,value+1)))
        require(actual==prior and actual in choices)
        action = choices.index(actual)+1
        q = action if role else 0
        start,accepted,built,at,used,done,mask = x
        require(c[-1] is None and mask==(1|1<<action))
        require(role not in seen[r,delay,m,action])
        seen[r,delay,m,action][role] = mask
        counts[r,delay,m,action,role] += 1
        if m=='late':
            require(accepted>=start+delay*1_000_000 and c[1]>=c[0]+delay*1_000_000)
        for label,target,v in [('operation',action,mask & ~1),
                               ('literal',q,mask & ~1),('guarded',q,mask),
                               ('drop',action,None if i%4==0 else mask & ~1)]:
            good = v==1<<target
            sender = built<used and built-start<250_000_000
            own = at<used and at-start<250_000_000
            strict = own and at-start<c[4]-c[0]
            counters = dict(n=1,exact=int(good),lost=int(v is None),
                            excluded=int(v is not None and not v & (1<<target)),
                            multiple=int(v is not None and v.bit_count()>1),
                            source=int(good and sender),own=int(good and own),
                            strict=int(good and strict))
            for key in ('all',m,f'{m}/{delay}',f'{m}/{delay}/q{q}',f'q{q}',f'order{a}'):
                groups[key][label].update(counters)
    require(set(counts)==set(product(range(repeats),DELAYS,('early','late'),(1,2),(0,1))))
    require(set(counts.values())=={1} and len(seen)==repeats*12)
    require(all(x[0]==x[1] for x in seen.values()))
    return dict(pairs=len(seen),groups=groups)


if __name__=='__main__':
    require(not (HERE/'seal372b.json').exists())
    rows,refs = capture()
    seal = commit(rows,dict(outcomes=digest(refs)),'seal372b.json')
    require(digest(refs)==seal['outcomes'])
    doc = score(rows,refs)
    with (HERE/'results372b.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,indent=2)
        f.write('\n')
    print(doc['groups']['all']['operation'])
