"""Post hoc timing ceilings, without labels or new runs.

Condition on recorded clocks. A different implementation can change the clocks.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import score259b as timing
from score259b import a, check, HERE, LIMIT, verify_or_write

DEST = HERE/'budget259.json'


def bounds(row):
    _,left,right,arrived,ready,issued,received,valid,use,end,back,mask,chosen,offered = row
    cut = min(left,right,LIMIT)
    return dict(n=1,issued=int(issued<cut),ready=int(ready<cut),
                jointly=int(max(ready,issued)<cut),
                received=int(offered and received<cut),verified=int(offered and valid<cut),
                strict=int(offered and issued<received and valid<min(use,cut) and end<LIMIT),
                ready_too_late=int(ready>=cut),
                issue_only_delay=int(ready<cut<=issued),
                no_early_read=int(max(ready,issued)<cut and (not offered or received>=cut)),
                read_unverified=int(offered and received<cut<=valid),
                verified_not_strict=int(offered and valid<cut and
                                        (issued>=received or valid>=use or end>=LIMIT)))


def audit():
    saved = json.loads(timing.DEST.read_bytes())
    check(saved['seal']==timing.LOCK and saved['script']==a.c.digest(Path(timing.__file__)))
    complete = defaultdict(list)
    totals = defaultdict(Counter)
    for i,mode,size,rows in timing.evidence():
        name = f'{mode}/{size}'
        summary = Counter()
        for row in rows:
            summary.update(bounds(row))
        n = len(rows)
        check(n==sum(summary[x] for x in ('ready_too_late','issue_only_delay',
                                         'no_early_read','read_unverified','verified_not_strict','strict')))
        check(summary['strict']<=summary['verified']<=summary['received']<=summary['jointly']
              <=min(summary['issued'],summary['ready']))
        totals[name].update(summary)
        phase_counts = [r[0] for r in saved['per_run'][name][i]]
        check(sum(phase_counts)==n)
        if all(phase_counts):
            required = sum((4*x+4)//5 for x in phase_counts)
            complete[name].append(dict(run=i,minimum=required,
                                       shortfall_ready=max(0,required-summary['ready']),
                                       shortfall_joint=max(0,required-summary['jointly']),
                                       shortfall_issue=max(0,required-summary['issued']),**summary))
    for k,v in totals.items():
        check(len(complete[k])==4 and v['n']==6088)
        check(v['strict']==saved['calls'][k]['all']['verified_both'])
    return dict(all=totals,full=complete,seal=timing.LOCK,
                scores=a.c.digest(timing.DEST),script=a.c.digest(Path(__file__)),
                post_hoc=True,corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,audit(),len(sys.argv)==2))
