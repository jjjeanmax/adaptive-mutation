"""Interleaved matched timing. Only the time of opening the local reader changes."""
from contextlib import closing
from queue import SimpleQueue
from pathlib import Path
import json
import sqlite3
import sys
import threading
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import guest67 as prior
from guest67 import now, check, wire, bind, listen, worker, Response, BASE, readout, consume


def prepared(rec,fn,omit,start_probe,events,gate):
    gate.wait()
    try:
        rec['prep_start']=now()
        with closing(sqlite3.connect(':memory:')) as copy:
            copy.execute('PRAGMA query_only=ON')
            rec['prepared']=now()
            pair=start_probe.get()
            if pair is None:
                return
            rec['probe_start']=now()
            k,v=pair
            other='z' if k!='z' else 'w'
            base=fn(copy,k,v)
            clones=((other,v),(k+'y',v),(k,v+'!'),(k,None))
            values=[wire(fn(copy,a,b))!=wire(base) for a,b in clones]
        m=dict(attempt=rec['attempt'],source='changes',values=values,at=now())
        rec['changes']=m
        if not omit:
            events.put(m)
    finally:
        events.put(None)


def warm(data):
    page,accounts,dest,kind,lang,constant,length,pair=data
    gate=threading.Event()
    updates=[[],[]]
    recs,workers,streams,inputs=[],[],[[],[]],[]
    for i,(k,papers,need,omit) in enumerate(pair):
        rec=dict(attempt=k,page=page,catalog=page[0],ready=now())
        fn=bind(lang,kind,constant,rec['catalog'])
        recs.append(rec)
        inputs.append(dict(attempt=k,accounts=accounts,destination=accounts[dest],
                           need=need,received=now(),**papers))
        start_probe,events=SimpleQueue(),SimpleQueue()
        for target,args in [(listen,(events,streams[i],updates[i])),
                            (prepared,(rec,fn,omit,start_probe,events,gate)),
                            (worker,(rec,gate,fn,kind,dest,length,start_probe,events))]:
            thread=threading.Thread(target=target,args=args)
            workers.append(thread)
            thread.start()
    opened=now()
    cut=now()
    for i,p in enumerate(inputs):
        p['cut']=cut
        recs[i]['opened']=opened
        streams[i].extend((Response(p,exercise=True),Response(p)))
    early=[readout(s,BASE) for s in streams]
    gate.set()
    try:
        outputs=consume(early)
    finally:
        for thread in workers:
            thread.join()
    for i,r in enumerate(recs):
        check('rows' in r and 'properties' in r and 'changes' in r)
        check(sorted(x['message']['source'] for x in updates[i])==
              (['properties'] if pair[i][-1] else ['changes','properties']))
    return dict(opened=opened,cut=cut,input=inputs,outputs=outputs,updates=updates),recs



def main():
    info=time.get_clock_info('perf_counter')
    print(json.dumps(dict(role='receiver',python=sys.version.split()[0],clock=info.implementation,
                          resolution=info.resolution,sqlite=sqlite3.sqlite_version,utc_ns=time.time_ns())))
    for line in sys.stdin.buffer:
        op,data=json.loads(line)
        check(op in ('warm','cold'))
        start=now()
        out,records=warm(data) if op=='warm' else prior.deliver(data)
        sys.stdout.buffer.write(wire([start,now(),[out,records]]))
        sys.stdout.buffer.flush()


if __name__=='__main__':
    main()
