"""Two local processes. Commit the previous ledger before releasing a new group."""
from base64 import b64encode
import json
import multiprocessing as mp
from pathlib import Path
import sys
import zlib

import live235 as t
import score236b as u
from live235 import (a, b, s, f, prev, HERE, MODES, SIZES, JOBS, check, recv, now,
                     SourceChoice, NotifiedHistory, PairDelivery, HEAD, ROW)
from capture236 import visible, bind, change, outcome, widen, z
from phase_request_opening_line import Retained

ARMS = ('plain', 'split', 'notice', 'early', 'joint')
DEST = HERE/'records236c.zb64'


def pins():
    paths = (Path(__file__), HERE/'PLAN236C.md', HERE/'live235.py')
    return dict(control=t.pins(), opening=u.h.pins(), lock=u.LOCK,
                extra={p.name:a.c.digest(p) for p in paths})


def targets(prefix, projections, sealed):
    before = s.h.decode(projections[prefix+'/notice'])
    col = u.prior.masks(sealed['r08b/'+prefix], u.h.LOCAL, [x[0] for x in before])
    joint = [(m, y) for m, (_,y) in zip(col['joint'], before, strict=True)]
    return before, joint


def adapter(rec):
    aliases = {}
    for _, (_, _, (service, _), _), _ in f.m.incoming(rec):
        aliases.setdefault(service, len(aliases))
    bits = {key:value for key, kind, value in z.support.support(rec['events']) if kind=='auth'}
    return change(rec), aliases, tuple(aliases), bits


def commit(kept, tracker, at, ledger, names, bits):
    calls, results = ledger
    tracker.reconcile(calls, results)
    if kept is None:
        return
    rows = []
    for lane, q, y in zip(bind(calls,results,tracker), calls, results, strict=True):
        bit = bits.get((q.token, q.before, y.after, names[q.service]))
        rotated = q.before != y.after
        event = outcome(q.method, q.kind, y.status, witness=bit, rotated=rotated)
        rows.append((lane,q.method,q.service,event,q.kind,bit,rotated,y.status))
    kept.close_checked(at, tuple(rows))


def broaden(kept, at, calls, proof, note, pairs):
    return tuple((widen(mask, kept.additions(at, lane, q.method, q.service, note),
                        boundary=True), fixed)
                 for q, lane, (mask,fixed) in zip(calls,proof,pairs,strict=True))


def run(pipe, slot, serial, groups, alert, model, order, arm, size, repeat, inputs):
    if arm not in ('early','joint'):
        serial, log = t.run(pipe,slot,serial,groups,alert,model,order,arm,size,repeat)
        return serial, (log, None)
    record, aliases, names, bits = inputs
    source = SourceChoice(JOBS, order)
    tracker = NotifiedHistory(model)
    kept = Retained() if arm=='joint' else None
    tasks = [b.numbers(p,None) for p in source.callers]
    pipe.send((size, repeat, arm, len(groups)))
    check(recv(pipe)=='configured')
    log, finish = [], []
    for at, actual, receipts, ledger, producers, sibling in groups:
        serial += 1
        n = len(actual)
        start = now()
        pipe.send((serial, start, n))
        sent = now()
        jobs = [next(tasks[k]) for k in producers]
        issued = now()
        shown = actual if sibling is None else (actual[0]._replace(before=sibling),)
        proof = tuple(source.read(q,m) for q,m,_ in jobs)
        bound = now()
        notice = None
        if alert and alert[1] < at:
            notice, alert = alert, None
        pairs = tracker.select(at,shown,receipts,proof,notice=notice)
        if kept is not None:
            pairs = broaden(kept, at, shown, proof, visible(record,aliases,at), pairs)
        chosen = now()
        published = slot.publish(serial,start,pairs)
        released = now()
        k, arrived, values = recv(pipe)
        barrier = now()
        check(k==serial and len(values)==n)
        commit(kept,tracker,at,ledger,names,bits)
        finish.append((barrier-start,now()-start))
        clock = (sent,sent,issued,bound,chosen,published,released)
        header = (serial, *(v-start if v is not None else -1 for v in clock), arrived)
        rows = [(owner,v,*pair,*row)
                for owner,v,pair,row in zip(producers,proof,pairs,values,strict=True)]
        log.append((header,rows))
    return serial, ((log,recv(pipe)),finish)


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
    slot = PairDelivery(ctx)
    pipe, child = ctx.Pipe()
    worker = ctx.Process(target=t.consumer, args=(child, slot))
    worker.start()
    child.close()
    try:
        check(recv(pipe) == 'ready')
        for i, rec in enumerate(f.m.source(root)):
            inputs = adapter(rec)
            for mode in MODES:
                prefix = f'{i}/{mode}'
                before, joint = targets(prefix, expected, sealed)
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
                            if arm not in t.CONTROLS:
                                model = CompactModel(frozen)
                            serial, log = run(pipe, slot, serial, groups, alert, model,
                                              (first, 1-first), arm, size, repeat, inputs)
                            records[f'{prefix}/{repeat}/{size}/{arm}'] = log
                            if arm not in t.CONTROLS:
                                target = joint if arm == 'joint' else before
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
    check(len(records) == 480 and serial == 204800)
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
