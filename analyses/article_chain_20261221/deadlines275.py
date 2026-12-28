"""What exactly is missing at the engineering checkpoint? Recount 273B, no new run."""
import json
from pathlib import Path
import sqlite3
import sys

import verify273b as prev
from capture275 import HERE,a,check,verify_or_write

DEST=HERE/'deadlines275.json'


def losses(cells):
    n,correct,submitted,received,timely,excluded,held,first,first_ok=cells
    check(0<=timely<=received<=submitted<=correct<=n)
    check(0<=first_ok<=min(timely,first) and first<=n)
    goal=(4*n+4)//5
    return dict(n=n,strict=timely,target=goal,deficit=max(0,goal-timely),
                correct=correct,wrong_or_ambiguous=n-correct,
                late_issue=correct-submitted,late_or_missing_receipt=submitted-received,
                late_registration=received-timely,first=first,first_ok=first_ok,
                excluded=excluded,accepted_excluded=held,
                exclusion_limit_met=20*max(excluded,held)<=n)


def compare(db,doc):
    db.execute("""CREATE VIEW stages275 AS SELECT *,mask=y AS right_mask,
               mask=y AND issued<tight AS sent_ok,
               mask=y AND issued<receipt AND hit AND receipt<tight AS read_ok,
               ok AND done<tight AS strict FROM scored""")
    cols="""count(*),sum(right_mask),sum(sent_ok),sum(read_ok),sum(strict),
            sum((mask&y)=0),sum((pick&y)=0),sum(first),sum(first AND strict)"""
    out={}
    for tag in doc['runs']:
        records={}
        rows=db.execute('SELECT i,q,'+cols+' FROM stages275 WHERE tag=? GROUP BY i,q',(tag,))
        for i,q,*cells in rows:
            v=losses(cells)
            check(v['strict']==doc['runs'][tag][i][q]['strict'])
            records.setdefault(i,{})['q'+str(q)]=v
        full={str(i):phases for i,phases in records.items() if len(phases)==6}
        failures={f'{i}/{k}':v for i,run in full.items() for k,v in run.items()
                  if v['deficit'] or not v['exclusion_limit_met']}
        passed=len(full)-len({k.split('/')[0] for k in failures})
        check(len(full)==4 and passed==doc['full_pass'][tag]['strict'])
        total=losses(db.execute('SELECT '+cols+' FROM stages275 WHERE tag=?',(tag,)).fetchone())
        check(total['n']==6088 and total['first']==93)
        check(total['first_ok']==doc['calls'][tag]['first']['strict'])
        out[tag]=dict(failed_cells=failures,all_calls=total,passed=passed,full=len(full),
                      missing=sum(v['deficit'] for v in failures.values()))
    return out


def evaluate(root):
    db=sqlite3.connect(':memory:')
    try:
        streams,telemetry,doc=prev.read()
        prev.ingest(db,root,streams,telemetry)
        prev.reconcile(db,doc)
        return dict(series='273B',seal=doc['seal'],scorer=a.c.digest(Path(__file__)),
                    measurements=compare(db,doc),new_measurements=False,corporate=None)
    finally:
        db.close()


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,evaluate(Path(sys.argv[1])),len(sys.argv)==3))
