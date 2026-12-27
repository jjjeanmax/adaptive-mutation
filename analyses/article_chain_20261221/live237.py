"""Two local numerical processes. Reference data never enter the consumer."""
from base64 import b64encode
from collections import Counter
import json
import multiprocessing as mp
from pathlib import Path
import sys
import zlib

import live236c as h
from live236c import (a, b, s, f, u, prev, HERE, MODES, SIZES, JOBS, check, recv, now,
                      SourceChoice, NotifiedHistory, Retained, HEAD, ROW, t, visible)
from phase_request_direct import DirectHistory, predict
from phase_request_delivery_group import GroupDelivery
from phase_request_delivery_pair import LIMIT
from phase_request_task_intake import UNKNOWN

ARMS = ('plain','split','parts','joint','fast','group')
CONTROLS = ARMS[:3]
DEST = HERE/'records237.zb64'


def pins():
    paths = (Path(__file__),HERE/'PLAN237.md',HERE/'live236c.py',
             a.LAB/'phase_request_direct.py',a.LAB/'phase_request_delivery_group.py')
    return dict(control=h.pins(),extra={p.name:a.c.digest(p) for p in paths})


def together(raw, ticket, order, start, totals):
    """Stop polling after success. No reread of the group for later positions.

    For a position already delivered, both probes are absent, hit=3 and
    selected is the original completed copy, *before* this position's begin.
    """
    values = [None]*len(order)
    found = None
    selected = 0
    for j in order:
        begin = now()
        hit = 3 if found is not None else 0
        early = late = 0
        codec = zlib.compressobj()
        first = len(raw)//4 if len(raw)==65536 else len(raw)//2
        head = codec.compress(raw[:first])
        point = now()
        if ticket is not None and found is None:
            found = ticket.probe_group(j)
            early = now()
            if found is not None:
                hit, selected = 1, early
        if len(raw)==65536:
            mid = len(raw)//2
            head += codec.compress(raw[first:mid])
            if ticket is not None and found is None:
                found = ticket.probe_group(j)
                late = now()
                if found is not None:
                    hit, selected = 2, late
            first = mid
        chunk = head + codec.compress(raw[first:]) + codec.flush()
        ready = now()
        if len(raw)!=65536 and ticket is not None and found is None:
            found = ticket.probe_group(j)
            late = now()
            if found is not None:
                hit, selected = 2, late
        pair = UNKNOWN if found is None else found[j]
        use = now()
        if use-start>=LIMIT:
            pair = UNKNOWN
        totals[j,pair] += len(chunk)
        end = now()
        row = (begin,point,early,ready,late,selected if hit else 0,use,end)
        values[j] = ((*(v-start if v else -1 for v in row),hit,*pair,len(chunk)),chunk)
    return values


def consumer(pipe, slot):
    with pipe:
        serial = 0
        pipe.send('ready')
        while True:
            config = pipe.recv()
            if config is None:
                return
            size, repeat, arm, n = config
            raw = b.z.BODY[:size]
            ref = zlib.compress(raw)
            totals = Counter()
            pipe.send('configured')
            for _ in range(n):
                group, start, count = pipe.recv()
                arrived = now()
                serial += 1
                check(group==serial and arrived>=start)
                order = range(count-1,-1,-1) if repeat else range(count)
                if arm in ('parts','group'):
                    ticket = slot.open_group(serial,start,count) if arm=='group' else None
                    values = together(raw,ticket,order,start,totals)
                else:
                    ticket = slot.open(serial,start,count) if arm not in CONTROLS else None
                    values = [None]*count
                    for j in order:
                        values[j] = t.compress_one(raw,ticket,j,arm!='plain',start,totals)
                check(all(block==ref for _,block in values))
                pipe.send((serial,arrived-start,[row for row,_ in values]))
            pipe.send(sorted([j,*pair,value] for (j,pair),value in totals.items()))


def run(pipe, slot, serial, groups, alert, model, order, arm, size, repeat, inputs):
    if arm in ('plain','split','joint'):
        return h.run(pipe,slot,serial,groups,alert,model,order,arm,size,repeat,inputs)
    record, aliases, names, bits = inputs
    enabled = arm!='parts'
    source = SourceChoice(JOBS,order) if enabled else None
    tracker = DirectHistory(model) if enabled else None
    kept = Retained() if enabled else None
    tasks = [b.numbers(p,None) for p in (source.callers if enabled else (None,None))]
    pipe.send((size,repeat,arm,len(groups)))
    check(recv(pipe)=='configured')
    log, finish = [], []
    for at,actual,receipts,ledger,producers,sibling in groups:
        serial += 1
        n = len(actual)
        start = now()
        pipe.send((serial,start,n))
        sent = now()
        if n==1 and enabled:
            job, marker, _ = next(tasks[producers[0]])
            issued = now()
            proof = (source.read(job,marker),)
        else:
            jobs = [next(tasks[k]) for k in producers]
            issued = now()
            proof = tuple(source.read(q,m) for q,m,_ in jobs) if enabled else (-1,)*n
        shown = actual if sibling is None else (actual[0]._replace(before=sibling),)
        bound = now()
        if enabled:
            note = None
            if alert and alert[1]<at:
                note, alert = alert,None
            pairs = predict(tracker,kept,at,shown,receipts,proof,note,visible(record,aliases,at))
        else:
            pairs = (UNKNOWN,)*n
        chosen = now()
        published = slot.publish(serial,start,pairs) if enabled else None
        released = now()
        k, arrived, values = recv(pipe)
        barrier = now()
        check(k==serial and len(values)==n)
        if enabled:
            h.commit(kept,tracker,at,ledger,names,bits)
            finish.append((barrier-start,now()-start))
        clock = (sent,sent,issued,bound,chosen,published,released)
        header = (serial,*(v-start if v is not None else -1 for v in clock),arrived)
        rows = [(owner,v,*pair,*row)
                for owner,v,pair,row in zip(producers,proof,pairs,values,strict=True)]
        log.append((header,rows))
    return serial, ((log,recv(pipe)),finish if enabled else None)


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
    pipe, child = ctx.Pipe()
    worker = ctx.Process(target=consumer, args=(child, slot))
    worker.start()
    child.close()
    try:
        check(recv(pipe) == 'ready')
        for i, rec in enumerate(f.m.source(root)):
            inputs = h.adapter(rec)
            for mode in MODES:
                prefix = f'{i}/{mode}'
                _, joint = h.targets(prefix, expected, sealed)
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
                            if arm not in CONTROLS:
                                model = CompactModel(frozen)
                            serial, log = run(pipe, slot, serial, groups, alert, model,
                                              (first, 1-first), arm, size, repeat, inputs)
                            records[f'{prefix}/{repeat}/{size}/{arm}'] = log
                            if arm not in CONTROLS:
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
