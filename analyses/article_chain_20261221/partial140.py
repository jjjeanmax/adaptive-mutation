"""Prediction pass only. Join against truth in a separate program."""
from itertools import groupby
from pathlib import Path
import sys
import outside140 as e
import request139 as p
from request139 import Query, Completion, HERE, LAB, read, save, digest, check
from phase_request_partial import PartialHistory

ARCHIVE = (*p.m.MODES,'empty')


def replay(model, rows):
    h = PartialHistory(*model)
    numbers = {}
    for tick,items in groupby(rows,lambda row:row[0]):
        group = []
        for _,(name,sid,obj,method),(after,status),missing in items:
            q = Query(name,sid,numbers.setdefault(obj,len(numbers)),method)
            out = h.infer(tick,q)
            check(out.reason!='invalid')
            yield tuple(out)
            group.append(Completion(q,after,200 if missing else status,not missing))
        h.commit(tick,tuple(group),complete=True)
        check(h.binding.valid)


def public(seq,mode):
    for j,(method,obj,status) in enumerate(seq,1):
        gap = status==999 or mode=='empty' or (mode=='tenth' and j%10==0)
        yield j,(str(j),'s',obj,method),('s',status),gap


def archive(rows,mode,i):
    missing = p.m.losses(len(rows),mode,i) if mode!='empty' else [True]*len(rows)
    for r,gap in zip(rows,missing,strict=True):
        yield (*r,gap)


def inputs():
    return {f.name:digest(f) for f in (Path(__file__),HERE/'PLAN140B.md',
            LAB/'phase_request_partial.py',HERE/'trace139.json',HERE/'trace140.json')}


def collect(folder,root):
    model = p.models()
    p.provenance(root)
    out = {}
    for i,run in enumerate(p.m.source(root)):
        rows = p.m.incoming(run)
        out[f'r08b/{i}'] = {mode:list(replay(model,archive(rows,mode,i))) for mode in ARCHIVE}
    for key,seq,_,_ in e.cases(folder):
        if not key.startswith('ties/'):
            out[key] = {mode:list(replay(model,public(seq,mode))) for mode in e.MODES}
    check(len(out)==684)
    return dict(pins=inputs(),tape=p.coded(out),sha256=p.sha256(p.pack(out)).hexdigest())


if __name__ == '__main__':
    save('trace140b',collect(Path(sys.argv[1]),Path(sys.argv[2])),sys.argv[3:])
