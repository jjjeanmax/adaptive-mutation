"""Identify the latest producer stage that can still meet the frozen deadlines."""
from collections import Counter
import json
from pathlib import Path
import sys

import score237b as h
from score237b import a, check, f, v, verify_or_write

DEST = h.HERE/'bound237.json'
STAGES = ('sent','issued','bound','chosen','published','released')


def need(n):
    return (4*n+4)//5


def audit(root):
    records = h.load()
    summary = json.loads(h.DEST.read_bytes())
    check(summary['records']==h.LOCK)
    out = {}
    for mode in h.MODES:
        for repeat in range(2):
            key = f'{mode}/4096/{repeat}/signal/main'
            table = {k:Counter() for k in ('all','single','leading','following',
                                           *(f'q{q}' for q in range(6)))}
            for i,rec in enumerate(f.m.source(root)):
                pre = f'{i}/{mode}/{repeat}/4096/'
                jobs = [records[pre+link+'/'+arm][0][0] for link in h.LINKS
                        for arm in ('plain','split')]
                refs = iter(v.t.prior.reference(rec))
                for (head,rows),*controls in zip(records[pre+'signal/group'][0][0],
                                                 *jobs,strict=True):
                    d = v.Head(*head)
                    for j,row in enumerate(rows):
                        q = next(refs)[3]
                        r = v.Row(*row)
                        limit = min(v.Row(*x[1][j]).used for x in controls)
                        ok = r.sent_main==1<<q
                        pos = len(rows)-1-j if repeat else j
                        kind = 'single' if len(rows)==1 else 'leading' if not pos else 'following'
                        for name in ('all',kind,'q'+str(q)):
                            g = table[name]
                            g.update(n=1,correct=int(ok))
                            if ok:
                                for field in STAGES:
                                    g[field] += int(getattr(d,field)<limit)
                check(next(refs,None) is None)
            for name,g in table.items():
                ref = summary['stats'][key][name]
                check(g['n']==ref['n'] and g['correct']==ref['correct']
                      and g['published']==ref['published_shared']
                      and g['released']==ref['released_shared'])
            deficits = {stage:sum(max(0,need(g['n'])-g[stage]) for name,g in table.items()
                                  if name.startswith('q')) for stage in STAGES}
            out[key] = dict(counts=table,minimum_deficit=deficits)
    return dict(records=h.LOCK,script=a.c.digest(Path(__file__)),rows=out)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
