"""Passive experiment 311B. Same observations, different completeness tracking."""
import sys
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture311 as a
from capture311 import cap, check, new
import phase_request_line_history as model

PIN = 'ff7f5e784be95a3ed2f23911e492d55e34dd3e30289079235bc44d9434b87451'
DEST = HERE/'forecasts311b.json'
START = ('complete','unknown')


def pins():
    check(cap.a.c.digest(a.DEST)==PIN)
    return {p.name:cap.a.c.digest(p) for p in (a.DEST,Path(a.__file__),
        HERE/'PLAN311B.md',Path(model.__file__),Path(__file__))}


def capture(stream,sub,masks):
    engines = [model.LineHistory(complete_start=s=='complete') for s in START]
    columns = [[],[]]
    changes = set()
    for at,q,receipts,notice,change,batch in stream:
        reset = notice is not None
        if change is not None and change not in changes:
            changes.add(change)
            reset = True
        op = sub.get(q.token) if q.kind==4 else None
        mask = next(masks)
        for out,engine in zip(columns,engines,strict=True):
            out.append(engine.issue(mask,at,q,receipts,changed=reset,subtype=op))
            check(not engine.stopped)
        result,bit,size,source = next(stream)
        for engine in engines:
            engine.close(result,bit,verified=source)
            check(not engine.stopped)
    check(next(masks,None) is None)
    return columns


def run(root):
    origin = pins()
    doc = json.loads(a.DEST.read_bytes())
    check(doc['pins']==a.pins() and tuple(doc['arms'])==new.ARMS)
    out = {s:dict(archive={},controls={},challenge=[]) for s in START}
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        sub = {e['request_id']:a.old.c.subtype(e['path']) for e in rec['events']
               if cap.base.f.t.p.direct(e)}
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            base = a.unpack(doc['archive'].pop(key))
            columns = capture(cap.remote(rec,i,mode),sub,(row[0] for row in base))
            for s,col in zip(START,columns,strict=True):
                out[s]['archive'][key] = a.packed(col)
    check(not doc['archive'])
    template = json.loads(a.old.DEST.read_bytes())['control']
    for (name,meta,stream,sub,_),stored in zip(a.schedules(),template,strict=True):
        check([name,json.loads(json.dumps(meta))]==stored[:2])
        size = len(stored[2])
        # Only the scored suffix has stored base decisions. State never uses a mask.
        masks = [63]*(len(stream)//2-size)+[row[4] for row in stored[2]]
        for s,col in zip(START,capture(iter(stream),sub,iter(masks)),strict=True):
            out[s]['controls'].setdefault(name,[]).extend(col[-size:])
    for s in START:
        for key,col in out[s]['controls'].items():
            check([x[0] for x in col]==[x[0] for x in a.unpack(doc['controls'][key])])
            out[s]['controls'][key] = a.packed(col)
    for (prefix,delay,stream),stored in zip(a.challenge(),doc['challenge'],strict=True):
        check([prefix,delay]==stored[:2])
        masks = [63]*(len(stream)//2-20)+[row[0] for row in a.unpack(stored[2])]
        for s,col in zip(START,capture(iter(stream),{},iter(masks)),strict=True):
            out[s]['challenge'].append([prefix,delay,a.packed(col[-20:])])
    return dict(pins=origin,arms=new.ARMS,results=out)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST,run(Path(sys.argv[1])),len(sys.argv)==3))
