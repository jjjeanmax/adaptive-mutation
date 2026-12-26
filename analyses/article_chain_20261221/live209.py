"""Interleaved observer comparison. No work starts behind the forecast.

Wire slots from 208B are retained for its unmodified consumer. Here slot
'early' means PreparedStream, slot 'parallel' the original PhaseStream.
BOTH are sent only AFTER dispatching the numerical job.
"""
from collections import defaultdict
from pathlib import Path
import sys
import capture209 as c
import live208b as u
from live208b import now, check, t, p, v, digest, HERE

SLOTS = {'early':'prepared','parallel':'original','control':'control'}
SIZE = 256


def pins():
    return dict(observer=c.pins(),validation=digest(HERE/'sealed209.json'),
                consumer=u.pins(),timing=digest(Path(__file__)))


def paired(models,data,lost,job,pipe,out):
    raw,groups,stamps,receipts = data
    streams = {'early':c.new_feed(models,lost,'pair'),'parallel':p.Feed(models,lost,'pair')}
    pipe.send((job,len(groups),len(raw),SIZE))
    trace = []
    order = bytearray()
    applied = defaultdict(bytearray)
    for g,(at,batch) in enumerate(groups):
        tick = at+10
        idx = batch[0][0]
        expected = None
        row = []
        prior = streams['early'].stream.prepared_calls
        for arm in u.ORDERS[(job+g)%6]:
            started = now()
            pipe.send((idx,len(batch),started))
            dispatched = now()
            packet = None
            if arm!='control':
                feed = streams[arm]
                answers = feed.estimate(tick,stamps[idx],batch)
                masks = bytes(item[2] for item in answers)
                packet = t.encode(job,g,idx,masks)
                issued = now()
                out.send_bytes(packet)
                sent = now()
                feed.finish(tick,batch,raw,receipts)
                finished = now()
                check(expected is None or expected==answers)
                expected = answers
            else:
                issued = sent = finished = dispatched
            check(pipe.poll(20))
            ready,sampled,selected,used,end,available,actual,echo = pipe.recv()
            check(packet==echo and started<=ready<=sampled<=selected<=used<=end<=now())
            check(not available or issued<=sampled)
            check(actual==u.choose(masks if available else None,len(batch),sampled-started))
            applied[arm].extend(actual)
            row.extend([dispatched-started,issued-started,sent-started,finished-started,
                        ready-started,sampled-started,selected-started,used-started,end-started,
                        int(available)])
        row.append(streams['early'].stream.prepared_calls-prior)
        trace.append(row)
        order.extend(x[2] for x in expected)
    check(pipe.poll(20))
    return dict(ledger=pipe.recv(),trace=t.coded(trace),forecast=v.m.p.coded(order),
                applied={k:v.m.p.coded(x) for k,x in applied.items()})


def run(root):
    stamp = pins()
    validation = p.c.read('sealed209')
    check(digest(HERE/'sealed206.json')==t.FROZEN and validation['pins']==c.pins())
    frozen = p.c.read('sealed206')
    models = p.build()
    ctx = t.get_context('spawn')
    here,remote = ctx.Pipe()
    inbox,out = ctx.Pipe(duplex=False)
    worker = ctx.Process(target=u.consume,args=(remote,inbox))
    worker.start()
    remote.close()
    inbox.close()
    records = {}
    try:
        check(here.poll(30) and here.recv()=='ready')
        for i,rec in enumerate(v.p.archives.m.source(root)):
            data = p.source(rec)
            for mode in v.MODES:
                lost = tuple(v.p.archives.m.losses(len(data[0]),mode,i))
                name = f'{mode}/{i}/pair'
                row = paired(models,data,lost,len(records),here,out)
                check(row['forecast']==frozen['jobs'][name]['columns'][2])
                check(sum(x[-1] for x in t.unpack(row['trace']))==
                      validation['records'][name]['prepared'])
                records[name] = row
            print(i+1,flush=True)
        here.send(None)
    finally:
        here.close()
        out.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join()
    check(worker.exitcode==0 and len(records)==24 and stamp==pins())
    return dict(pins=stamp,slots=SLOTS,records=records)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'live209.json').exists())
    t.save('live209',run(Path(sys.argv[1])),sys.argv[2:])
