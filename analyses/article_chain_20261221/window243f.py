"""An extra zero-cost read after ready, with all previously measured clocks fixed."""
from collections import Counter
import json
from pathlib import Path
import sys
import latency243f as p

s,h,r,check = p.s,p.h,p.r,p.check
OUT = h.HERE/'window243f.json'


def window(d,x,limit):
    return max(d.published,x.ready)<min(x.used,limit) and x.done<s.g.LIMIT


def audit(root):
    data = s.load()['records']
    measured = json.loads(p.OUT.read_bytes())
    check(measured['records']==s.LOCK and measured['scores']==h.old.a.c.digest(s.OUT))
    r.old.edge.order.provenance(root)
    truth = [[ref[3] for ref in r.old.reference(rec)] for rec in h.old.h.f.m.source(root)]
    summary = {}
    for key,stats in measured['summaries'].items():
        mode,size,repeat,arm = key.split('/')
        if arm!='single':
            continue
        c = Counter(n=0,miss=0,room=0,observed=0)
        phases = Counter()
        for i,labels in enumerate(truth):
            def rows(method):
                (log,_),_ = data[f'{i}/{mode}/{repeat}/{size}/{method}']
                return [(s.v.Head(*hd),s.v.Row(*row)) for hd,entries in log for row in entries]
            controls = [rows(k) for k in h.ARMS if '/' in k]
            check(len(controls)==4)
            for q,(d,x),*rest in zip(labels,rows(arm),*controls,strict=True):
                phases[q] += 1
                c['n'] += 1
                limit = min(row.used for _,row in rest)
                reason = p.reason(x,limit,d,1<<q)
                if reason=='miss':
                    c.update(miss=1,room=int(window(d,x,limit)))
                if reason=='correct':
                    c['observed'] += 1
        check(c['miss']==stats['counts']['miss'] and c['observed']==stats['counts']['correct'])
        check(len(phases)==6 and c['n']==6088)
        c['necessary'] = sum((4*n+4)//5 for n in phases.values())
        c['ceiling'] = c['observed']+c['room']
        summary[key] = c
    return dict(records=s.LOCK, latency=h.old.a.c.digest(p.OUT),
                post_hoc=True, fixed_clocks=True, summaries=summary)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
