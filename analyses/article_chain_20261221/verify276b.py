"""Reconcile local measurements with a separate SQL pass and common deadlines."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch

import deadlines275 as deadline
import score276b as current
from score276b import before,previous,HERE,a,t,check

DEST=HERE/'verify276b.json'


def compare(root):
    db=sqlite3.connect(':memory:')
    sql=deadline.prev
    try:
        # The immediately preceding worker is 273B, as used in shared_old.
        with patch.object(sql,'SERIES',sql.SERIES+('276b',)):
            streams,telemetry,doc=sql.read()
        sql.ingest(db,root,streams,telemetry)
        sql.reconcile(db,doc)
        targets=deadline.compare(db,doc)
    finally:
        db.close()
    refs=[previous.reference(rec) for rec in a.ARCH.m.source(root)]
    bounds=current.evaluator_base()
    totals=defaultdict(lambda:defaultdict(Counter))
    for br,cr in zip(before.batches(),current.batches(),strict=True):
        i,m,size,atomic,semaphore,limits=br
        check(br[:3]==cr[:3] and atomic==cr[4])
        tag=f'{m}/{size}'
        first=bounds.groups(refs[i])[1]
        cells=defaultdict(lambda:[Counter() for q in range(6)])
        for j,(r,b,c,p,u,v) in enumerate(zip(cr[3],semaphore,atomic,limits,cr[5],refs[i],strict=True)):
            check(r[4]==b[4]==c[4] and b[-4]==r[-4]==c[-4] and u==min(p,*c[:4]))
            q=v[3]
            cut=min(u,*r[:4],*b[:4])
            for name,row in (('272b',b),('273b',c),('276b',r)):
                value=bounds.evaluate(row,r,cut,q)
                dest=cells[name][q]
                dest.update(n=1,first=int(j in first),strict=value['strict'],
                            excluded=value['excluded'],used=value['accepted_excluded'],
                            first_ok=value['strict']*int(j in first))
        for name,run in cells.items():
            dest=totals[tag][name]
            for part in run:
                dest.update(part)
            if all(run):
                dest.update(full=1,passed=int(all(5*x['strict']>=4*x['n'] and
                            20*max(x['used'],x['excluded'])<=x['n'] for x in run)))
    for tag,group in totals.items():
        check(all((r['full'],r['n'],r['first'])==(4,6088,93) for r in group.values()))
        check(group['276b']['strict']==targets[tag]['all_calls']['strict'])
    return dict(measurements=targets,common=totals,pins=[previous.LOCK,before.LOCK,current.LOCK],
                scorer=a.c.digest(Path(__file__)),corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,compare(Path(sys.argv[1])),len(sys.argv)==3))
