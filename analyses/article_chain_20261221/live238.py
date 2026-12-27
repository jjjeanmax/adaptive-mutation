"""A controlled local comparison of direct and materialized group inference."""
from base64 import b64encode
import json
import multiprocessing as mp
from pathlib import Path
import sys
import zlib

import live237 as prev_run
from live237 import a, b, s, f, u, prev, HERE, MODES, SIZES, check, recv, GroupDelivery, HEAD, ROW
from live237 import h, now, SourceChoice, JOBS, Retained, DirectHistory, predict, visible
from live237b import StartChannel, pins as parent_pins
from phase_request_batch import BatchHistory
from phase_request_numeric_launch import NumericLaunch

ARMS = ('pipe/plain','signal/plain','pipe/split','signal/split','signal/base','signal/direct')
DEST = HERE/'records238.zb64'


def pins():
    paths = (Path(__file__),HERE/'PLAN238.md',a.LAB/'phase_request_batch.py')
    return dict(control=parent_pins(),extra={p.name:a.c.digest(p) for p in paths})


def run(pipe, slot, serial, groups, alert, model, order, arm, size, repeat, inputs):
    channel, base = arm.split('/')
    pipe.signal = channel == 'signal'
    if arm in ARMS[:4]:
        serial, result = prev_run.run(pipe,slot,serial,groups,alert,model,order,
                                      base,size,repeat,inputs)
        return serial, (*result, None)
    check(channel=='signal' and base in ('base','direct'))
    direct = base=='direct'
    record, aliases, names, bits = inputs
    source = SourceChoice(JOBS,order)
    tracker = BatchHistory(model) if direct else DirectHistory(model)
    kept = Retained()
    tasks = [b.numbers(p,None) for p in source.callers]
    pipe.send((size,repeat,'group',len(groups)))
    check(recv(pipe)=='configured')
    log, finish, stamps = [], [], []
    for at,actual,receipts,ledger,producers,sibling in groups:
        serial += 1
        n = len(actual)
        first_ready = None
        start = now()
        pipe.send((serial,start,n))
        sent = now()
        if n==1:
            job, marker, _ = next(tasks[producers[0]])
            issued = now()
            proof = (source.read(job,marker),)
        else:
            jobs = [next(tasks[k]) for k in producers]
            issued = now()
            proof = tuple(source.read(q,m) for q,m,_ in jobs)
        shown = actual if sibling is None else (actual[0]._replace(before=sibling),)
        bound = now()
        note = None
        if alert and alert[1]<at:
            note, alert = alert,None
        if n>1 and direct:
            pairs,first_ready = tracker.batch(kept,at,shown,receipts,proof,note,
                                              visible(record,aliases,at),repeat,now)
        else:
            pairs = predict(tracker,kept,at,shown,receipts,proof,note,visible(record,aliases,at))
        chosen = now()
        published = slot.publish(serial,start,pairs)
        released = now()
        k, arrived, values = recv(pipe)
        barrier = now()
        check(k==serial and len(values)==n)
        stamps.append((chosen if first_ready is None else first_ready)-start)
        h.commit(kept,tracker,at,ledger,names,bits)
        finish.append((barrier-start,now()-start))
        clock = (sent,sent,issued,bound,chosen,published,released)
        header = (serial,*(v-start if v is not None else -1 for v in clock),arrived)
        rows = [(owner,v,*pair,*row)
                for owner,v,pair,row in zip(producers,proof,pairs,values,strict=True)]
        log.append((header,rows))
    return serial, ((log,recv(pipe)),finish,stamps)


def capture(root):
    sys.path.insert(0, str(HERE.parents[1]/'.venv'/'local230'))
    from phase_request_compact_tree import CompactModel, NATIVE
    check(NATIVE)
    stamp = pins()
    past = prev.load()
    expected, sealed = s.load(), u.load()
    frozen = json.loads(f.MODEL.read_bytes())
    records = {}
    serial = 0
    ctx = mp.get_context('spawn')
    slot = GroupDelivery(ctx)
    left, child = ctx.Pipe()
    link = NumericLaunch(ctx)
    pipe = StartChannel(left,link)
    worker = ctx.Process(target=prev_run.consumer, args=(StartChannel(child,link), slot))
    worker.start()
    child.close()
    try:
        check(recv(pipe) == 'ready')
        for i, rec in enumerate(f.m.source(root)):
            inputs = prev_run.h.adapter(rec)
            for mode in MODES:
                prefix = f'{i}/{mode}'
                _, joint = prev_run.h.targets(prefix, expected, sealed)
                old = prev.cap.decode(past.pop(prefix))
                groups = b.workload(rec, i, mode, {j for j,x in enumerate(old) if x[2]})
                alert = s.h.alerts(rec, 0)
                offset = (i+MODES.index(mode)) % len(ARMS)
                sequence = ARMS[offset:]+ARMS[:offset]
                for repeat in range(2):
                    first = (i+repeat)%2
                    for size in (SIZES[::-1] if repeat else SIZES):
                        for arm in (sequence[::-1] if repeat else sequence):
                            model = None
                            if arm.endswith(('/base','/direct')):
                                model = CompactModel(frozen)
                            serial, log = run(pipe, slot, serial, groups, alert, model,
                                              (first, 1-first), arm, size, repeat, inputs)
                            records[f'{prefix}/{repeat}/{size}/{arm}'] = log
                            if arm.endswith(('/base','/direct')):
                                target = joint
                                check([row[2:4] for _, rows in log[0][0] for row in rows] == target)
            print(i, serial, flush=True)
        pipe.send(None)
    finally:
        pipe.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join(5)
    check(worker.exitcode == 0 and not past and stamp == pins())
    check(len(records) == 576 and serial == 245760)
    return dict(pins=stamp, head=HEAD, row=ROW, records=records,
                python=list(sys.version_info[:3]), compression=zlib.ZLIB_RUNTIME_VERSION,
                original_delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])), sort_keys=True, separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw, 9))+b'\n')
    print(len(raw), target.stat().st_size, a.c.digest(target))
