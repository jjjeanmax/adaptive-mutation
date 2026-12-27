"""Timed passive receiver comparison. No truth, stored control clocks or outcome labels."""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import live249 as past
from live249 import (HERE, LAB, MODES, SIZES, GRANT, UNKNOWN, Receiver, check, now,
                     calibration, save, pack, digest)

OUT = HERE/'records250.zb64'
LOCK = HERE/'pins250.json'
ARMS = ('plain','split','previous','whole','group')


def pins():
    paths = (Path(__file__),HERE/'PLAN250.md',LAB/'phase_request_group.c',
             LAB/'phase_request_group_receiver.py',LAB/'build_phase_group.py',
             LAB/'tests/test_phase_request_group_receiver.py',HERE/'records249.sha256',
             HERE/'score249.py',LAB/'phase_request_attempt_history.py',
             LAB/'phase_request_execution_frame.py',LAB/'phase_request_direct.py')
    return dict(base=past.pins(),extra={p.name:digest(p) for p in paths})


def clocks(data,model,size,reverse,arm,group_cls):
    seats,batches = data
    raw = past.u.h.prev.b.z.BODY[:size]
    reference = zlib.compress(raw)
    ops = tuple(bytes(bytearray(raw)) for _ in range(2))
    check(ops[0] is not ops[1] and arm in ARMS)
    whole = arm in ('plain','whole','group')
    cls = group_cls if arm=='group' else Receiver
    obs = None if arm in ('plain','split') else cls(seats,model,ops,2,(GRANT,GRANT),GRANT)
    ledger = Counter()
    trace = []
    for events,owners,close in batches:
        start = now()
        n = len(owners)
        order = reversed(range(n)) if reverse else range(n)
        if obs:
            frames = obs.frames
            tick = events[-1]['at']
            samples = [(frames[k],ops[k],tick-1) for k in owners]
            answers = obs.begin(events,samples,start)
            issued = now()-start
        else:
            issued = -1
        rows = [None]*n
        for j in order:
            k = owners[j]
            operand = ops[k]
            begin = now()
            if whole:
                out = zlib.compress(operand)
            else:
                mid = size//2
                codec = zlib.compressobj()
                out = codec.compress(operand[:mid])+codec.compress(operand[mid:])+codec.flush()
            ready = now()
            if obs:
                token = events[-1]['calls'][j]['token']
                checked,used,done,ok,pair = obs.record(token,frames[k],operand,len(out))
            else:
                checked = -1
                pair = UNKNOWN
                ok = False
                used = now()
                ledger[-1,pair] += len(out)
                done = now()
            rows[j] = (out,begin,ready,checked,used,done,ok,pair)
        if obs:
            check(obs.finish(close,now()))
        end = now()
        record = []
        for j,(out,begin,ready,tested,used,done,ok,pair) in enumerate(rows):
            check(out==reference)
            proposed = answers[j] if obs else (*UNKNOWN,-1,0)
            record.append([owners[j],*proposed[:3],proposed[3]-tick if obs else 0,
                           begin-start,ready-start,tested-start if obs else -1,
                           used-start,done-start,ok,*pair,len(out)])
        trace.append([issued,end-start,record])
    if obs:
        ledger = obs.totals()
    return [trace,sorted([k,*p,v] for (k,p),v in ledger.items())],getattr(obs,'optimized',0)


def schedule(i,mode,reverse):
    offset = (i+MODES.index(mode))%len(ARMS)
    arms = ARMS[offset:]+ARMS[:offset]
    return tuple(reversed(arms)) if reverse else arms


def capture(root,smoke=False):
    for sub in ('local230','local250'):
        sys.path.insert(0,str(HERE.parents[1]/'.venv'/sub))
    from phase_request_compact_tree import CompactModel,NATIVE
    from phase_request_group_receiver import GroupReceiver
    stamp = pins()
    check(NATIVE and GroupReceiver.fast and (smoke or stamp==json.loads(LOCK.read_bytes())))
    info = calibration()
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    records,counts = {},{}
    for i,rec in enumerate(past.u.h.old.h.f.m.source(root)):
        for mode in MODES:
            data = past.u.h.inputs(rec,i,mode)
            if smoke:
                data = data[0],data[1][:32]
            for reverse in range(2):
                prefix = f'{i}/{mode}/{reverse}/'
                for size in (reversed(SIZES) if reverse else SIZES):
                    for arm in schedule(i,mode,reverse):
                        key = prefix+str(size)+'/'+arm
                        records[key],n = clocks(data,model,size,reverse,arm,GroupReceiver)
                        if arm=='group':
                            counts[key] = n
        print(i,flush=True)
        if smoke:
            break
    check(stamp==pins() and (smoke or (len(records),len(counts))==(480,96)))
    return dict(pins=stamp,clock=info,python=list(sys.version_info[:3]),optimized=counts,
                zlib=zlib.ZLIB_RUNTIME_VERSION,records=records,original_delivery=None,corporate=None)


if __name__=='__main__':
    args = sys.argv[1:]
    if args==['--pin']:
        with LOCK.open('xb') as f:
            f.write(pack(pins()))
    elif len(args)==2 and args[1]=='--smoke':
        capture(Path(args[0]),True)
    else:
        check(len(args)==2 and args[1]=='--record' and not OUT.exists())
        save(OUT,capture(Path(args[0])))
