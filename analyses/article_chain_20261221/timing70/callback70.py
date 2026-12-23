"""Instrument the same benign workload with and without a synchronous callback."""
from pathlib import Path
from queue import SimpleQueue
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest70 import Choice, prepare, execute, now, check, wire, consume, bind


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
        verdict=self.model.observe(actual,prepared,received)['reread']
        packet=consume(dict(reread=verdict))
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
        receipts=[[now(),src,body] for src,body in stub['receipts']]
        p=dict(stub,receipts=receipts,received=now())
        inputs.append(p)
        cache=[]
        hook=Callback(tag,Choice(p),cache,updates[i])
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
        check(op in ('plain','queue','sync'))
        start=now()
        out,records=run(op,data)
        sys.stdout.buffer.write(wire([start,now(),[out,records]]))
        sys.stdout.buffer.flush()
