"""Receipt and actual use in a passive local observer vs the two-process 244."""
from base64 import b64encode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import live244 as h
from live244 import HERE, check, MODES, SIZES, UNKNOWN, now
from phase_request_entry_observer import EntryObserver, GAP

OUT = HERE/'records245.zb64'
REMOTE = (*h.ARMS[:4],'direct')
LOCAL = ('local/plain','local/split','at_entry')
ARMS = REMOTE+LOCAL
digest = h.old.a.c.digest


def pins():
    paths = (Path(__file__),HERE/'PLAN245.md',HERE/'score245.py',
             h.old.a.LAB/'phase_request_entry_observer.py')
    return dict(control=h.pins(),extra={p.name:digest(p) for p in paths})


def sequence(i,mode,repeat):
    # Cycle the first position and reverse the entire sequence on return.
    k = (i+MODES.index(mode)) % len(ARMS)
    arms = ARMS[k:]+ARMS[:k]
    return arms[::-1] if repeat else arms


def local(data, model, arm, size, repeat):
    seats,batches = data
    raw = h.prev.b.z.BODY[:size]
    reference = zlib.compress(raw)
    operands = (bytes(bytearray(raw)),bytes(bytearray(raw)))
    check(operands[0] is not operands[1])
    observer = EntryObserver(seats,model,operands,2) if arm=='at_entry' else None
    plain = arm=='local/plain'
    log,bins = [],Counter()
    for events,group,close in batches:
        start = now()
        n = len(group)
        order = range(n-1,-1,-1) if repeat else range(n)
        if observer:
            frames = observer.state.frames
            tick = events[-1]['at']
            samples = [(frames[k],operands[k],tick-1) for k in group]
            sample = now()
            answers = observer.begin(events,samples,start)
            issued = now()
        else:
            sample = issued = -1
        completed = [None]*n
        for j in order:
            k = group[j]
            operand = operands[k]
            begin = now()
            if plain:
                out = zlib.compress(operand)
            else:
                mid = size//2
                codec = zlib.compressobj()
                out = codec.compress(operand[:mid])+codec.compress(operand[mid:])+codec.flush()
            ready = now()
            if observer:
                token = events[-1]['calls'][j]['token']
                at = now()
                pair = observer.take(token,frames[k],operand,at)
                checked = now()
                deadline = start+min(GAP,answers[j].until-tick)
                used = now()
                if used>=deadline:
                    pair = UNKNOWN
            else:
                at = checked = -1
                pair = UNKNOWN
                used = now()
            bins[j,pair] += len(out)
            done = now()
            completed[j] = (out,begin,ready,at,checked,used,done,pair)
        barrier = now()
        if observer:
            check(observer.finish(close,barrier))
        closed = now()
        rows = []
        for j,(out,begin,ready,at,checked,used,done,pair) in enumerate(completed):
            check(out==reference)
            proposed = answers[j] if observer else (*UNKNOWN,-1,0)
            rows.append((group[j],*proposed[:3],
                         proposed[3]-tick if observer else 0,
                         *(t-start if t>=0 else -1 for t in (begin,ready,at,checked,used,done)),
                         *pair,len(out)))
        log.append(((sample-start if observer else -1,issued-start if observer else -1,
                     barrier-start,closed-start),rows))
    return log,sorted([j,*p,v] for (j,p),v in bins.items())


def capture(root,smoke=False):
    sys.path.insert(0,str(HERE.parents[1]/'.venv'/'local230'))
    from phase_request_compact_tree import CompactModel,NATIVE
    check(NATIVE)
    stamp = pins()
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    records,serial,local_groups = {},0,0
    ctx = h.mp.get_context('spawn')
    slot = h.GroupDelivery(ctx)
    left,child = ctx.Pipe()
    link = h.NumericLaunch(ctx)
    pipe = h.StartChannel(left,link)
    worker = ctx.Process(target=h.prev.consumer,args=(h.StartChannel(child,link),slot))
    worker.start()
    child.close()
    try:
        check(h.recv(pipe)=='ready')
        for i,rec in enumerate(h.old.h.f.m.source(root)):
            for mode in MODES:
                data = h.inputs(rec,i,mode)
                if smoke:
                    data = data[0],data[1][:10]
                for repeat in range(2):
                    for size in (SIZES[::-1] if repeat else SIZES):
                        for arm in sequence(i,mode,repeat):
                            if arm in LOCAL:
                                log = local(data,model,arm,size,repeat)
                                local_groups += len(data[1])
                            else:
                                serial,log = h.run(pipe,slot,serial,data,model,arm,size,repeat)
                            records[f'{i}/{mode}/{repeat}/{size}/{arm}'] = log
            print(i,serial,local_groups,flush=True)
            if smoke:
                break
        pipe.send(None)
    finally:
        pipe.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join(5)
    check(worker.exitcode==0 and stamp==pins())
    if not smoke:
        check((serial,local_groups,len(records))==(204800,122880,768))
    return dict(pins=stamp,records=records,python=list(sys.version_info[:3]),
                compression=zlib.ZLIB_RUNTIME_VERSION,original_delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3)
    if sys.argv[2]=='--smoke':
        capture(Path(sys.argv[1]),True)
    else:
        target = Path(sys.argv[2])
        check(not target.exists())
        raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
        with target.open('xb') as stream:
            stream.write(b64encode(zlib.compress(raw,9))+b'\n')
        print(len(raw),target.stat().st_size,digest(target))
