"""Assess the separate repeat-opening control and its maximum available support."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import repeat266 as r
from score266 import a,live,measure,reference,check,verify_or_write

DEST = live.HERE/'repeat_score266.json'
LOCK = '92228204d3b032f4e63db2ae08d30dcccfc86deb3c45f5f332e5e596fd4cc77b'


def profile(rec,i,refs):
    # Diagnostic using actual server links AFTER scoring, no client receipt filter.
    stream = live.old.old.inputs(rec,i,'clean')
    lines = {}
    out = Counter()
    for ref in refs:
        t,q,seen,n,c = next(stream)
        res,w = next(stream)
        line = lines.pop(q.before,[])
        before = any(x[1].method=='POST' for x in line)
        if q.kind==3 and not before:
            out['initial_open'] += 1
            out['initial_success'] += int(w is True and res.status==200)
        if len(line)>=2 and q.kind==2 and line[-1][1].kind==2:
            opened = next((k for k in range(len(line)-1,-1,-1) if line[k][1].kind!=2),-1)
            if opened>=0 and line[opened][1].kind==3 and line[opened][2].status==200:
                initial,op,_,_ = line[opened]
                out['after_open'] += 1
                if op.service==q.service and 0<t-initial<=250000000:
                    out['recent'] += 1
                    out[f'q{ref[3]}'] += 1
                    out['prior_post'] += int(any(x[1].method=='POST' for x in line[:opened]))
        lines[res.after] = line+[(t,q,res,w)]
    check(next(stream,None) is None)
    return out


def score(root):
    check(a.c.digest(r.DEST)==LOCK)
    saved = json.loads(r.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['program']==a.c.digest(Path(r.__file__)))
    counts = defaultdict(lambda:defaultdict(Counter))
    support = defaultdict(Counter)
    routes = Counter()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        routes.update(profile(rec,i,refs))
        for mode in ('clean','both_bursts/0'):
            rows = live.unpack(saved['records'].pop(f'{i}/{mode}'))
            for v,ref in zip(rows,refs,strict=True):
                q = ref[3]
                if v.support:
                    support[mode][f'q{q}'] += 1
                for field,value in zip(live.ARMS,v[:-1],strict=True):
                    for tag in ('all',f'q{q}'):
                        measure(counts[mode][tag+'/'+field],value,v.baseline,q)
    check(not saved['records'])
    return dict(observed=counts,support=support,history=routes,
                corporate=None,delivery=None,seal=LOCK,scorer=a.c.digest(Path(__file__)))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
