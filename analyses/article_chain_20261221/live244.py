"""Direct current-frame comparison. Public numerical outputs only, no labels."""
from base64 import b64encode
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
import sys
import zlib

import live243f as base
from live243f import (HERE, old, prev, check, recv, now, GroupDelivery, HEAD, ROW,
                      StartChannel, NumericLaunch, MODES, SIZES, inputs, UNKNOWN)
from phase_request_fixed_session import FixedSession

OUT = HERE/'records244.zb64'
ARMS = (*base.ARMS[:4],'single','direct')
LOCK = base.LOCK


def pins():
    paths = (Path(__file__),HERE/'PLAN244.md',HERE/'score243f.py',
             old.a.LAB/'phase_request_fixed_session.py')
    return dict(base=base.pins(),extra={p.name:old.a.c.digest(p) for p in paths})


def direct(state,events,indices):
    observed = events[-1]['at']-1
    frames = state.frames
    return state.issue(events,[(frames[k],frames[k].operand,observed) for k in indices])


def match(model,i,stream,arm,actual):
    """Compare sealed control or replay a reset from the misbound documents."""
    expected,emitted = bytearray(),bytearray()
    for pos,block in enumerate(stream):
        events = block['loss' if arm=='control' else 'all_wrong']
        row = events[-1]
        if pos==0:
            previous,frames = base.open_session(events[:2],model,True)
            state = FixedSession(events[:2],model,(object(),object()),2)
            events = events[2:]
        if row['op']=='close':
            check(not previous.feed(row))
            closed = state.close(row)
            check(closed == (not previous.gap))
            if not closed:
                check(arm=='common' and state.failed and previous.conflicts>0)
            continue
        indices = [actual[c['token']] ^ int(arm=='common' and old.h.base.applies(i,c['token']))
                   for c in row['calls']]
        out = direct(state,events,indices)
        before = base.issue(previous,frames,events,indices)
        for reply,ref in zip(out,before,strict=True):
            owner = 0 if ref['task'] is None else 1+int(ref['task'][-1])
            expected.extend((ref['main'],ref['fixed'],owner))
            emitted.extend((reply.main,reply.fixed,1+reply.index))
        check(expected==emitted and state.failed==previous.gap)
    check(previous.pending is None and state.pending is None and state.failed==previous.gap)
    return bytes(emitted)


def verify_conditions(root, model):
    check(old.a.c.digest(old.DEST)==LOCK)
    saved = json.loads(old.DEST.read_bytes())
    check(old.pins()==saved['pins'])
    audit = {}
    for i,rec in enumerate(old.h.f.m.source(root)):
        owners = old.h.base.b.schedule(rec['clients'])
        for mode in MODES:
            blocks = list(old.h.streams(rec,i,mode))
            for arm in ('control','independent','common'):
                raw = match(model,i,blocks,arm,owners)
                if arm=='control':
                    sealed = old.unpack(saved['records'][f'{mode}/control/{i}'][0])
                    check(raw==bytes(v for k,v in enumerate(sealed) if k%4!=2))
                audit[f'{mode}/{arm}/{i}'] = (len(raw)//3,raw[2::3].count(0),sha256(raw).hexdigest())
    check(sum(v[0] for v in audit.values())==36528 and len(audit)==72)
    return audit


def sequence(i, mode, repeat):
    d = (i+MODES.index(mode)) % len(ARMS)
    order = ARMS[d:]+ARMS[:d]
    return order[::-1] if repeat else order


def run(pipe, slot, serial, data, model, arm, size, repeat):
    seats,batches = data
    enabled = arm in ('single','direct')
    if arm=='direct':
        state = FixedSession(seats,model,(object(),object()),2)
    elif enabled:
        state,frames = base.open_session(seats,model,True)
    pipe.signal = not arm.startswith('pipe')
    pipe.send((size,repeat,'group' if enabled else arm.split('/')[1],len(batches)))
    check(recv(pipe)=='configured')
    log, finish = [],[]
    for events,group,close in batches:
        serial += 1
        n = len(group)
        start = now()
        pipe.send((serial,start,n))
        sent = now()
        if arm=='direct':
            result = direct(state,events,group)
            bound = now()
            pairs = tuple((r.main,r.fixed) for r in result)
            proof = [r.index for r in result]
            check(proof == group)
        elif enabled:
            result = base.issue(state,frames,events,group)
            bound = now()
            pairs = tuple((r['main'],r['fixed']) for r in result)
            proof = [int(x['task'][-1]) for x in result]
            check(proof == group)
        else:
            bound = sent
            pairs = (UNKNOWN,)*n
            proof = (-1,)*n
        chosen = now()
        published = slot.publish(serial,start,pairs) if enabled else None
        released = now()
        k,arrived,values = recv(pipe)
        barrier = now()
        check(k==serial and len(values)==n)
        if arm=='direct':
            check(state.close(close))
        elif enabled:
            check(not state.feed(close))
        finish.append((barrier-start,now()-start))
        header = (serial,sent-start,sent-start,sent-start,bound-start,chosen-start,
                  -1 if published is None else published-start,released-start,arrived)
        rows = [(actual,observed,*pair,*row)
                for actual,observed,pair,row in zip(group,proof,pairs,values,strict=True)]
        log.append((header,rows))
    return serial, ((log,recv(pipe)),finish)


def capture(root):
    sys.path.insert(0,str(HERE.parents[1]/'.venv'/'local230'))
    from phase_request_compact_tree import CompactModel,NATIVE
    check(NATIVE)
    stamp = pins()
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    verified = verify_conditions(root,model)
    print('equivalent',sum(v[0] for v in verified.values()),flush=True)
    records = {}
    serial = 0
    ctx = mp.get_context('spawn')
    slot = GroupDelivery(ctx)
    left,child = ctx.Pipe()
    link = NumericLaunch(ctx)
    pipe = StartChannel(left,link)
    worker = ctx.Process(target=prev.consumer,args=(StartChannel(child,link),slot))
    worker.start()
    child.close()
    try:
        check(recv(pipe)=='ready')
        for i,rec in enumerate(old.h.f.m.source(root)):
            for mode in MODES:
                data = inputs(rec,i,mode)
                for repeat in range(2):
                    for size in (SIZES[::-1] if repeat else SIZES):
                        for arm in sequence(i,mode,repeat):
                            serial,log = run(pipe,slot,serial,data,model,arm,size,repeat)
                            records[f'{i}/{mode}/{repeat}/{size}/{arm}'] = log
            print(i,serial,flush=True)
        pipe.send(None)
    finally:
        pipe.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join(5)
    check(worker.exitcode==0 and serial==245760 and stamp==pins() and len(records)==576)
    return dict(pins=stamp, verified=verified, head=HEAD,row=ROW,records=records,
                python=list(sys.version_info[:3]), compression=zlib.ZLIB_RUNTIME_VERSION,
                original_delivery=None, corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(len(raw),target.stat().st_size,old.a.c.digest(target))
