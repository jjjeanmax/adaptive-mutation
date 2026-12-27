"""Separate feasible histories of the two sources. No truth or actor at issue."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import sys

import score236 as prior
from capture236 import (HERE, s, a, f, check, MODES, codec, verify_or_write, notices, bind,
                        stream, change, z, outcome, Interrupted, BoundHistory, widen)
from phase_request_opening_line import PerLine, Retained

DEST = HERE/'forecasts236b.json'
LOCAL = ('base','matched','retained','wrong','joint')
OLD = ('base','some','left','right')


def pins():
    paths = (Path(__file__), HERE/'PLAN236B.md', a.LAB/'phase_request_opening_line.py')
    return dict(control=prior.h.pins(), lock=prior.LOCK,
                added={p.name:a.c.digest(p) for p in paths})


def local(rec,i,mode,columns):
    machine = Interrupted('notice')
    alert = s.h.alerts(rec,0)
    record = change(rec)
    matched, kept = BoundHistory(), Retained()
    evidence = {k:v for k, kind, v in z.support.support(rec['events']) if kind=='auth'}
    sources = iter(f.m.incoming(rec))
    aliases, raw = {}, bytearray()
    position = 0
    for at,calls,receipts,results,_ in z.inputs(rec,i,mode,set()):
        note = None
        if alert and alert[1]<at:
            note,alert = alert,None
        group = [next(sources) for _ in calls]
        for (stamp,(token,_,(service,_),_),_),call in zip(group,calls,strict=True):
            check(stamp==at and call.token==token and
                  aliases.setdefault(service,len(aliases))==call.service)
        now,_,wrong = notices(record,aliases,at)
        for work in machine.issue(at,calls,receipts,notice=note):
            q = work.call
            args = at, work.confirmed, q.method, q.service
            base = columns['base'][position]
            old = widen(base,matched.additions(*args,now))
            check(old == columns['matched'][position])
            extra = kept.additions(*args,now)
            row = (base, old, widen(base,extra), widen(base,kept.additions(*args,wrong)),
                   widen(base,extra,boundary=True))
            check(row[2] & old == old and row[4] & columns['joint'][position] ==
                  columns['joint'][position])
            raw.extend(row)
            position += 1
        machine.close(results)
        rows = []
        for lane,q,y,item in zip(bind(calls,results,machine),calls,results,group,strict=True):
            bit = evidence.get((q.token,q.before,y.after,item[1][2][0]))
            rotated = q.before!=y.after
            event = outcome(q.method,q.kind,y.status,witness=bit,rotated=rotated)
            rows.append((lane,q.method,q.service,event,q.kind,bit,rotated,y.status))
        matched.close(at,tuple(x[:4] for x in rows))
        kept.close_checked(at,tuple(rows))
    check(position==len(columns['base']))
    return bytes(raw)


def prepare(events,i,mode,base,flip=False):
    h = PerLine()
    loss = iter(a.ARCH.m.losses(len(base),mode.removeprefix('both_'),i))
    raw = bytearray()
    for at,signals,item,status in events:
        if signals is None:
            check(h.returned(at,item^flip,status))
            continue
        verb,service,kind = item
        missing = next(loss)
        check(h.begin(at,verb,service,0 if missing else kind))
        pred = h.prepare(base[len(raw)//len(OLD)], signals[0])
        x,y = (pred.right,pred.left) if flip else (pred.left,pred.right)
        raw.extend((pred.base,x|y,x,y))
        check(h.closed(None if missing else status))
    check(len(raw)==len(OLD)*len(base))
    return bytes(raw)


def job(args):
    i,events,bases = args
    output = []
    for mode,base in zip(MODES,bases,strict=True):
        raw = prepare(events,i,mode,base)
        check(prepare(events,i,mode,base,True)==raw)
        output.append(raw)
    return output


def decode(data,key,names):
    rows = codec.decode(data[key],len(names))
    return dict(zip(names,zip(*rows,strict=True),strict=True))


def capture(root,folder):
    stamp = pins()
    past = prior.load()
    records = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in MODES:
            key = f'r08b/{i}/{mode}'
            raw = local(rec,i,mode,decode(past,key,prior.LABELS))
            records[key] = codec.encode(raw)
    with ProcessPoolExecutor(max_workers=4) as pool:
        for part in a.PARTS:
            records_in = a.source(folder,part)
            def jobs():
                for j,rec in enumerate(records_in):
                    bases = [decode(past,f'{part}/{j}/{m}',prior.EARLY)['base'] for m in MODES]
                    yield j,list(stream(rec)),bases
            for i,out in enumerate(pool.map(job,jobs())):
                for mode,raw in zip(MODES,out,strict=True):
                    key = f'{part}/{i}/{mode}'
                    cols = decode(past,key,prior.EARLY)
                    check(raw[1::len(OLD)]==bytes(cols['some']))
                    records[key] = codec.encode(raw)
            print(part,flush=True)
    check(records.keys()==past.keys() and pins()==stamp)
    return dict(pins=stamp,records=records,local=list(LOCAL),earlier=list(OLD))


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
