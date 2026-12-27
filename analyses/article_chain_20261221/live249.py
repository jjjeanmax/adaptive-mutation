"""Passive two-task replay. Raw r08b and names stay local, no phase truth is opened."""
from collections import Counter
import json
from pathlib import Path
import sys
import time
import zlib

import live245 as u
from live245 import HERE, MODES, SIZES, check, now, digest, GAP, UNKNOWN, EntryObserver
from live248 import save, pack, LAB
from phase_request_revision_receiver import Receiver, Assignment

LOCK = HERE/'pins249.json'
OUT = HERE/'records249.zb64'
ARMS = ('plain','split','previous','scoped')
CASES = ('unchanged','change','restore','recreate','common','missing','silent')
GRANT = Assignment(14,1,16,3)
OTHER = GRANT._replace(plan=4)


def pins():
    paths = (Path(__file__),HERE/'PLAN249.md',HERE/'live248.py',
             HERE/'model222.json',LAB/'phase_request_revision_receiver.py',
             LAB/'phase_request_fixed_session.py',LAB/'phase_request_entry_observer.py',
             LAB/'phase_request_attempt_history.py',LAB/'phase_request_compact_tree.py',
             LAB/'phase_request_compact_tree.c',u.h.old.DEST,HERE/'records245.sha256')
    return dict(base=u.pins(),capture={p.name:digest(p) for p in paths})


def calibration():
    stamps = [now() for _ in range(20001)]
    diffs = Counter(b-a for a,b in zip(stamps,stamps[1:]))
    check(min(diffs)>=0)
    info = time.get_clock_info('perf_counter')
    check(info.monotonic)
    return dict(delta_ns=sorted(diffs.items()),resolution=info.resolution,
                implementation=info.implementation)


def observer(seats,model,operands):
    return Receiver(seats,model,operands,2,(GRANT,GRANT),GRANT)


def intervene(rec,which,case):
    # Journal of local commits. An unreported commit is deliberately hidden.
    journal = []
    def write(k,v):
        if k==2:
            rec.replace_shared(v)
        elif case!='silent':
            rec.replace(rec.frames[k],v)
        journal.append([k,0 if v is None else v.plan])
    if case!='unchanged':
        k = 2 if case in ('common','missing') else which
        write(k,None if case in ('recreate','missing') else OTHER)
        if case in ('restore','recreate','common'):
            write(k,GRANT)
    return journal


def faults(data,model,case,which,reverse):
    seats,batches = data
    ops = (object(),object())
    rec = observer(seats,model,ops)
    log = []
    for events,owners,close in batches:
        start = now()
        cut = events[-1]['at']
        probes = [(rec.frames[k],ops[k],cut-1) for k in owners]
        snapshot = rec.snapshot()
        issued = rec.begin(events,probes,start)
        sent = now()
        mixed = len(set(owners))==2
        journal = intervene(rec,which,case) if mixed else []
        present = rec.snapshot()
        n = len(owners)
        rows = [None]*n
        for j in (reversed(range(n)) if reverse else range(n)):
            token = events[-1]['calls'][j]['token']
            k = owners[j]
            grant,latest = snapshot[k],present[k]
            # Three comparison rules have the same direct record, when present.
            whole = bool(latest and grant.serial==latest.serial)
            equal = bool(latest and grant.task.value==latest.task.value
                         and grant.shared.value==latest.shared.value)
            outcome = rec.record(token,rec.frames[k],ops[k],1)
            if mixed:
                a = issued[j]
                rows[j] = [k,*a[:3],a.until-cut,whole,equal,
                           outcome.accepted,*outcome.pair,outcome.checked-start,
                           outcome.used-start,outcome.done-start]
        check(rec.finish(close,now()))
        if mixed:
            log.append([journal,sent-start,rows])
            if case=='change':
                rec.replace(rec.frames[which],GRANT)
            elif case=='missing':
                rec.replace_shared(GRANT)
    return [log,sorted([k,*m,v] for (k,m),v in rec.totals().items())]


def clocks(data,model,size,reverse,arm):
    seats,batches = data
    raw = u.h.prev.b.z.BODY[:size]
    reference = zlib.compress(raw)
    ops = tuple(bytes(bytearray(raw)) for _ in range(2))
    check(ops[0] is not ops[1])
    scoped = arm=='scoped'
    previous = arm=='previous'
    obs = observer(seats,model,ops) if scoped else (
        EntryObserver(seats,model,ops,2) if previous else None)
    ledger = Counter()
    trace = []
    for events,owners,close in batches:
        start = now()
        n = len(owners)
        order = reversed(range(n)) if reverse else range(n)
        if obs:
            frames = obs.frames if scoped else obs.state.frames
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
            if arm=='plain':
                out = zlib.compress(operand)
            else:
                mid = size//2
                codec = zlib.compressobj()
                out = codec.compress(operand[:mid])+codec.compress(operand[mid:])+codec.flush()
            ready = now()
            if obs:
                token = events[-1]['calls'][j]['token']
            if scoped:
                checked,used,done,ok,pair = obs.record(token,frames[k],operand,len(out))
            else:
                if previous:
                    pair = obs.take(token,frames[k],operand,now())
                    checked = now()
                    deadline = start+min(GAP,answers[j].until-tick)
                    used = now()
                    ok = used<deadline
                    if not ok:
                        pair = UNKNOWN
                else:
                    checked = -1
                    pair = UNKNOWN
                    ok = False
                    used = now()
                ledger[k if ok else -1,pair] += len(out)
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
    if scoped:
        ledger = obs.totals()
    return [trace,sorted([k,*p,v] for (k,p),v in ledger.items())]


def schedule(i,mode,reverse):
    offset = (i+MODES.index(mode))%len(ARMS)
    arms = ARMS[offset:]+ARMS[:offset]
    return tuple(reversed(arms)) if reverse else arms


def capture(root,smoke=False):
    sys.path.insert(0,str(HERE.parents[1]/'.venv'/'local230'))
    from phase_request_compact_tree import CompactModel,NATIVE
    stamp = pins()
    check(NATIVE and (smoke or stamp==json.loads(LOCK.read_bytes())))
    calibration_data = calibration()
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    records,changes = {},{}
    for i,rec in enumerate(u.h.old.h.f.m.source(root)):
        for mode in MODES:
            data = u.h.inputs(rec,i,mode)
            if smoke:
                data = data[0],data[1][:32]
            for reverse in range(2):
                prefix = f'{i}/{mode}/{reverse}/'
                for size in (reversed(SIZES) if reverse else SIZES):
                    for arm in schedule(i,mode,reverse):
                        records[prefix+str(size)+'/'+arm] = clocks(data,model,size,reverse,arm)
                for case in CASES:
                    for side in range(2 if case in ('change','restore','recreate','silent') else 1):
                        changes[prefix+case+'/'+str(side)] = faults(data,model,case,side,reverse)
        print(i,flush=True)
        if smoke:
            break
    check(stamp==pins() and (smoke or (len(records),len(changes))==(384,528)))
    return dict(pins=stamp,clock=calibration_data,python=list(sys.version_info[:3]),
                zlib=zlib.ZLIB_RUNTIME_VERSION,records=records,changes=changes,
                original_delivery=None,corporate=None)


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
