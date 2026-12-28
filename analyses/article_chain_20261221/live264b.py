"""Preserve timing route 264 exactly, varying only the observer class."""
from base64 import b64encode
from collections import Counter
import json
from pathlib import Path
import sys
from time import perf_counter_ns as now
from unittest.mock import patch
import zlib

import live264 as base
from live264 import a, check, t, HERE
from phase_request_prepared_history import PreparedHistory

DEST = HERE/'records264b.zb64'
PREVIOUS = 'f06bc770f2080a0f67d949cd8a8972a601b7e5ae8ec54421dff918cf51e2eeac'


def pins():
    paths = (Path(__file__),HERE/'PLAN264B.md',Path(base.__file__),
             a.LAB/'phase_request_prepared_history.py',base.DEST)
    check(a.c.digest(base.DEST)==PREVIOUS)
    return base.pins() | {f.name:a.c.digest(f) for f in paths}


def events(rec,i,case):
    mode,_,offset = case.partition('/')
    return base.observations(rec,i+int(offset or 0),mode)


def verify(root):
    """Stream without current outcomes. Open the saved predictions separately."""
    records = json.loads(t.DEST.read_bytes())['records']
    rules = t.format262.table()
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    counts = Counter()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in t.MODES:
            obs = PreparedHistory(tree,rules)
            stream = events(rec,i,mode)
            tickets = {}
            rows = []
            for at,q,receipts,notice,change,batch in stream:
                answer = obs.continuation(at,q,receipts,notice=notice,change=change,
                               proof=tickets.get(q.before),notes=batch)
                rows.append(answer)
                outcome,witness,length = next(stream)
                proof = obs.close(outcome,witness,size=length,access_source=witness is not None)
                check(not obs.broken)
                if q.before!=outcome.after:
                    tickets.pop(q.before,None)
                    tickets[outcome.after] = proof
            expected = t.unpack(records.pop(f'{i}/{mode}'))
            check(rows==[tuple(r[3:8]) for r in expected])
            counts.update(n=len(rows),reused=obs.reused,discarded=obs.discarded)
    check(not records and counts['n']==6088*49)
    return counts


def profile(root):
    """Include the cost of processing every previous response in both arms."""
    rules = t.format262.table()
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    results = {}
    classes = [base.ContinuationHistory,PreparedHistory]
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in base.MODES:
            predictions = []
            for cls in classes[::1 if i%2==0 else -1]:
                obs = cls(tree,rules)
                stream = events(rec,i,mode)
                tickets = {}
                rows = []
                masks = []
                for at,q,receipts,notice,change,batch in stream:
                    start = now()
                    answer = obs.continuation(at,q,receipts,notice=notice,change=change,
                                   proof=tickets.get(q.before),notes=batch)
                    elapsed = now()-start
                    outcome,witness,length = next(stream)
                    opened = now()
                    proof = obs.close(outcome,witness,size=length,access_source=witness is not None)
                    if q.before!=outcome.after:
                        tickets.pop(q.before,None)
                        tickets[outcome.after] = proof
                    rows.append((elapsed,now()-opened))
                    masks.append(answer)
                    check(not obs.broken)
                predictions.append(masks)
                results[f'{i}/{mode}/{cls.__name__}'] = rows
            check(predictions[0]==predictions[1])
    return results


def record(root):
    stamp = pins()
    checks = verify(root)
    print(checks,flush=True)
    stats = profile(root)
    # The unmodified driver of 264 verifies joint equality and all counter
    # totals again. Only the constructor in its parent process is replaced.
    with patch.object(base,'ContinuationHistory',PreparedHistory):
        archive = base.capture(root)
    check(stamp==pins() and base.ContinuationHistory is t.ContinuationHistory)
    archive.update(variant=stamp,verified=checks,profile=stats)
    payload = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(payload,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2] in ('--record','--verify'))
    if sys.argv[2]=='--verify':
        print(verify(Path(sys.argv[1])))
    else:
        check(not DEST.exists())
        record(Path(sys.argv[1]))
