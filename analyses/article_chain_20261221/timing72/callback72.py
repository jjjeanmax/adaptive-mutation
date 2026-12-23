"""Instrument the same benign workload with and without a synchronous callback."""
from pathlib import Path
from queue import SimpleQueue
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest70 import prepare, execute, now, check, wire, consume, bind, support, answer, COMPARISONS
from workflow_phase_review.task_pool_usage import allocation


class Choice:
    def __init__(self, p, keys, sizes):
        self.p=p
        self.keys=keys
        self.costs=sizes
        self.cache=None

    def assign(self,t):
        p=self.p
        if p['fixed'] and not p['tied']:
            return p['queue'][0],None
        item=allocation(p['attempt'],self.keys,self.costs,p['eligible'],p['pool'],at=t,max_age=250_000_000)
        return item.unit,item.valid_until

    def prepare(self):
        # The input snapshot is frozen and owned by this single operation.
        started=now()
        if self.p['pool'] is None or self.p['pool'][0]<started:
            self.cache=self.assign(started)
        return [started,now()]

    def observe(self, actual, copy, t):
        p=self.p
        if (actual['attempt']!=p['attempt'] or actual['version']!=2 or actual['at']>=t):
            return answer(reason='unbound')
        unit,until=self.cache if self.cache is not None else self.assign(t)
        if until is not None and t>=until:
            unit=None
        candidates=support('relations',actual['values'])
        if (copy and copy['at']<t and copy['version']==2 and copy['attempt']==p['attempt']
                and copy['page']==actual['page'] and copy['base']==actual['value']):
            candidates.intersection_update(COMPARISONS[tuple(copy['bits'])])
        if not candidates:
            return answer(reason='conflict')
        if unit is None:
            return answer(candidates|{'q0'},'uncertain')
        return answer({'q0'} if unit==p['destination'] else candidates,'matched')


class Callback:
    def __init__(self, mode, model, cache, out):
        self.mode=mode
        self.model=model
        self.cache=cache
        self.out=out
        self.messages=SimpleQueue()

    def put(self, value):
        if value is None or self.mode=='plain':
            return
        if self.mode=='queue':
            self.messages.put(value)
        else:
            self.answer(value)

    def serve(self):
        self.answer(self.messages.get())

    def answer(self, actual):
        prepared=self.cache[0] if self.cache else None
        received=now()
        # Same computation in both variants. Only the predeclared answer goes on the wire.
        verdict=self.model.observe(actual,prepared,received)
        packet=consume(dict(fused=verdict))
        self.out.update(packet,receipt=received,copy=prepared)


def run(tag,data):
    page,accounts,dest,kind,lang,length,pair=data
    gate=threading.Event()
    updates=[{},{}]
    recs,workers,inputs=[],[],[]
    for i,stub in enumerate(pair):
        k=stub['attempt']
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,False,rec['catalog'])
        recs.append(rec)
        p=dict(stub,pool=[now(),stub['pool']] if stub['pool'] else None,received=now())
        inputs.append(p)
        cache=[]
        model=Choice(p,[x['attempt'] for x in pair],[x['size'] for x in pair])
        if tag=='prepared':
            rec['lookup']=model.prepare()
        hook=Callback(tag,model,cache,updates[i])
        jobs=[(prepare,(rec,fn,gate,cache)),(execute,(rec,gate,fn,kind,dest,length,hook))]
        if tag=='queue':
            jobs.insert(0,(hook.serve,()))
        for target,args in jobs:
            worker=threading.Thread(target=target,args=args)
            workers.append(worker)
            worker.start()
    opened=now()
    for rec in recs:
        rec['opened']=opened
    gate.set()
    for thread in workers:
        thread.join()
    check(all('rows' in r and 'prepared' in r for r in recs))
    check(all(bool(z)==(tag!='plain') for z in updates))
    return dict(opened=opened,input=inputs,updates=updates),recs


if __name__=='__main__':
    info=time.get_clock_info('perf_counter')
    print(json.dumps(dict(role='receiver',python=sys.version.split()[0],clock=info.implementation,
                          resolution=info.resolution,sqlite=sqlite3.sqlite_version,utc_ns=time.time_ns())))
    for line in sys.stdin.buffer:
        op,data=json.loads(line)
        check(op in ('plain','queue','sync','prepared'))
        start=now()
        out,records=run(op,data)
        sys.stdout.buffer.write(wire([start,now(),[out,records]]))
        sys.stdout.buffer.flush()
