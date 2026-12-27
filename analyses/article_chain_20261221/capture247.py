"""Create passive forecasts without the evaluation labels. No dispatch or actuation."""
from base64 import b64encode,b64decode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import capture222 as old
import capture246 as cap
import fit247 as fit
from fit247 import HERE,a,h,check,verify_or_write,PREVIOUS
from phase_request_routine_refit import ARMS,models
from phase_request_attempt_history import AttemptHistory
from phase_request_worker_history import Call,Result
from phase_request_handler_history import signature, OPEN, HandlerHistory, HandlerPhase
from phase_request_two_lines import apply

OUT = HERE/'forecasts247.json'
TRAINED = '5f342d5afc42d80c5e144a840d5a286ad418ac51319150c411205864f3b4e8c2'
TELEMETRY = 'c92d7347b83d004f60cff000da5beddc5be47d0b9c7cd028dfb8aaa0a52661db'
MODES = cap.MODES
NUM = ('ordinary247b','ordinary247c')
digest = a.c.digest


def pins():
    paths = [PREVIOUS,fit.OUT,old.SEAL,cap.PATH,Path(__file__),Path(fit.__file__),
             a.LAB/'phase_request_routine_refit.py',a.LAB/'phase_request_attempt_history.py',
             a.LAB/'phase_request_fixed_session.py',a.LAB/'phase_request_dispatch_tree.py']
    paths += [HERE/f'{name}.json' for name in NUM]
    hashes = {p.name:digest(p) for p in paths}
    check(hashes[fit.OUT.name]==TRAINED and hashes['ordinary247b.json']==fit.BASE
          and hashes['ordinary247c.json']==TELEMETRY)
    check(hashes[old.SEAL.name]=='03b50b013f3fc709d742062da6fd1358e32e24420355fd9ee417db5946917344')
    check(hashes[cap.PATH.name]=='39724983f4f68d3634ba9c2dee5a9069270dea91cd7ca5a3e4c4907a2f6b3108')
    return hashes


def fitted():
    d = json.loads(fit.OUT.read_bytes())
    original = json.loads(PREVIOUS.read_bytes())
    check(d['pretrained']==digest(PREVIOUS) and d['threshold']==original['threshold']
          and d['fit']==digest(Path(fit.__file__)) and d['plan']==digest(HERE/'PLAN247.md'))
    return (models(original,d['phase'],fit.unpack(d['prior'])),fit.unpack(d['added']),
            (HandlerPhase(original),HandlerPhase(dict(original,phase=d['phase']))))


def encode(rows):
    width = len(rows[0])
    check(width in (2,4,5) and all(len(r)==width for r in rows))
    data = bytes(x for row in rows for x in row)
    entry = [width,len(rows),a.pin(data),b64encode(zlib.compress(data,9)).decode('ascii')]
    check(decode(entry)==rows)
    return entry


def decode(info):
    width,n,seal,buf = info
    raw = zlib.decompress(b64decode(buf,validate=True))
    check(width in (2,4,5) and n>0 and len(raw)==width*n and a.pin(raw)==seal)
    rows = list(zip(*[iter(raw)]*width,strict=True))
    check(all(1<=x<=63 for row in rows for x in row[:4]))
    if width==5:
        check(all(row[4] in (0,1) for row in rows))
    return rows


def numeric(events,number,mode,variants,added):
    """No family, cycle number, expected class, readiness or score flag in events."""
    histories = [AttemptHistory(v) for v in variants]
    losses = a.ARCH.m.losses(len(events),mode.removeprefix('both_'),number)
    alias = 'first'
    out = []
    for tick,((verb,site,actual,status),lost) in enumerate(zip(events,losses,strict=True),1):
        call = Call(str(tick),alias,verb,site,0 if lost else actual)
        x = signature(histories[0].past,verb,site,call.kind)
        preds = tuple(hist.estimate(tick,[call],None)[0][0] for hist in histories)
        out.append(preds+(int(x in added),))
        # Only after forecasting. The alias transition is a separate observation.
        opened = actual==OPEN and status==200
        if opened:
            alias = 'v'+str(tick)
        result = Result(call.token,alias,None if lost else status,False)
        for hist in histories:
            hist.close(tick,[(call,result,True if opened else None)])
    return out


def development():
    # Project the original checked 246 schedules into calls. Reproduction
    # of the original 600 and 1215 counts is checked at scoring, not fitting.
    from itertools import product
    start = ('POST',0,OPEN,200)
    read = ('GET',0,fit.numeric.CATALOG,200)
    for _ in product(range(3),repeat=5):
        yield [start]+[read]*5
    for previous,length,width in product(range(1,9),range(1,6),range(1,4)):
        yield ([start]+[read]*length)*previous+[start]+[read]*5


def bound(rec,i,mode,variants,archived):
    replay = cap.replay
    seats,batches = replay.inputs(rec,i,mode)
    clients = [replay.FixedSession(seats,v,(object(),object()),2) for v in variants]
    out = []
    for events,owners,close in batches:
        answers = [replay.direct(client,events,owners) for client in clients]
        for k,group in zip(owners,zip(*answers,strict=True),strict=True):
            check(all(r.index==k for r in group))
            out.append(tuple(r.main for r in group))
        for client in clients:
            check(client.close(close))
    check([r[0] for r in out]==[r[0] for r in cap.unpack(archived)])
    return out


def legacy(events,i,mode,estimators,archived):
    # All possible histories are shared. Do not select by true owner.
    out = []
    tracker = HandlerHistory()
    for j,kind,options in h.examples(events,i,mode,tracker):
        out.append(tuple(apply(e.evidence(options,kind),e.common) for e in estimators))
    idx = old.METHODS.index('common')
    check(tracker.reason is None and bytes(r[0] for r in out)==old.decode(archived)[idx::len(old.METHODS)])
    return out


def capture(folder,root):
    locked = pins()
    variants,added,estimators = fitted()
    raw = {}
    for i,events in enumerate(development()):
        raw[f'development/{i}/clean'] = encode(numeric(events,i,'clean',variants,added))
    for name in NUM:
        corpus = json.loads((HERE/(name+'.json')).read_bytes())
        for i,r in enumerate(corpus['runs']):
            events = [row[:4] for row in r['events']]
            for mode in MODES:
                raw[f'{name}/{i}/{mode}'] = encode(numeric(events,i,mode,variants,added))
    print('ordinary',flush=True)
    control = json.loads(cap.PATH.read_bytes())['records']
    older = json.loads(old.SEAL.read_bytes())['jobs']
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        counts = Counter()
        for i,rec in enumerate(source):
            if part!='r08b':
                events = list(h.timed(rec))
            for mode in MODES:
                key = f'{part}/{i}/{mode}'
                if part=='r08b':
                    rows = bound(rec,i,mode,variants,control[key])
                else:
                    rows = legacy(events,i,mode,estimators,older[key])
                raw[key] = encode(rows)
                counts[mode]+=len(rows)
        check(counts==dict.fromkeys(MODES,6088 if part=='r08b' else a.N[part]))
        print(part,counts,flush=True)
    check(pins()==locked)
    return dict(pins=locked,arms=ARMS,modes=MODES,records=raw,corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,capture(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
