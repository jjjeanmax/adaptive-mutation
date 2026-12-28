"""Retrospective checks. No change to estimates or recorded deadlines."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import score266c as s
from capture265r import old, check, verify_or_write, a, HERE
from phase_request_handler_history import CATALOG, OPEN

DEST = HERE/'diagnostic266.json'
STAGES = {5:'arrive', 8:'both', 9:'ledger_start', 10:'ledger_end',
          11:'publish_return', 12:'received', 13:'use', 14:'done'}


def observed(rec,i,refs):
    stream = old.inputs(rec,i,'clean')
    lines = {}
    out = Counter()
    for ref in refs:
        t,q,_,_,_ = next(stream)
        res,w = next(stream)
        line = lines.pop(q.before,[])
        if len(line)>=2 and q.kind==CATALOG and line[-1][1].kind==CATALOG:
            opened = next((k for k in range(len(line)-1,-1,-1)
                           if line[k][1].kind!=CATALOG),-1)
            if opened>=0 and line[opened][1].kind==OPEN and line[opened][2].status==200:
                initial,r,_,_ = line[opened]
                if 0<t-initial<=250000000 and r.service==q.service:
                    denial = (opened>0 and line[opened-1][2].status==401
                              and line[opened-1][3] is False)
                    out.update(recent=1,prior_confirmed_denial=int(denial))
                    out[f'q{ref[3]}'] += 1
        lines[res.after] = line+[(t,q,res,w)]
    check(next(stream,None) is None)
    return out


def report(root):
    stream = iter(s.batches())
    agg = defaultdict(list)
    history = Counter()
    doc = json.loads(s.DEST.read_bytes())
    check(doc['seal']==s.LOCK)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = s.reference(rec)
        history.update(observed(rec,i,refs))
        for mode in s.MODES:
            for size in s.trial.SIZES:
                ii,mm,sz,rows,_,limits = next(stream)
                check((ii,mm,sz)==(i,mode,size))
                parts = doc['runs'][f'{mode}/{size}'][i]
                if size!=4096 or not all(c.get('n') for c in parts):
                    continue
                cells = [Counter() for q in range(6)]
                for x,p,v in zip(rows,limits,refs,strict=True):
                    q = v[3]
                    if x[-4]!=1<<q:
                        continue
                    tight = min(*x[:4],x[7],p,s.run.LIMIT)
                    for k,name in STAGES.items():
                        seen = k<12 or (x[-1] and x[8]<x[12])
                        cells[q][name] += int(seen and max(x[5],x[k])<tight)
                for q,(c,d) in enumerate(zip(cells,parts,strict=True)):
                    check(c['done']==d['strict'] and c['both']==d['both_before'])
                    agg[mode].append((c,(4*d['n']+4)//5,i,q,d['n']))
    check(next(stream,None) is None)
    totals = {}
    for mode,cases in agg.items():
        check(len(cases)==24 and sum(x[-1] for x in cases)==2311)
        totals[mode] = dict(n=sum(x[-1] for x in cases),minimum=sum(x[1] for x in cases),
            counts={name:sum(c[name] for c,*_ in cases) for name in STAGES.values()},
            below={name:sum(c[name]<d for c,d,*_ in cases) for name in STAGES.values()},
            deficit={name:sum(max(0,d-c[name]) for c,d,*_ in cases) for name in STAGES.values()},
            before_receipt_failures=[dict(run=i,phase=q,correct=c['both'],need=d,n=n)
                                     for c,d,i,q,n in cases if c['both']<d])
    return dict(history=history,totals=totals,source=a.c.digest(s.DEST),
                method=a.c.digest(Path(__file__)),retrospective=True,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,report(Path(sys.argv[1])),len(sys.argv)==3))
