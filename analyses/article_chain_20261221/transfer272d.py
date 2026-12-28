"""Transport diagnostic with oracle lanes. No phase accuracy claim."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture272d as live
from capture272d import a, check, HERE, verify_or_write, Ratios
from phase_request_relative_risk import small
from phase_request_transition_risk import safe

DEST = HERE/'transfer272d.json'
LOCK = '5b6b77c0fa0ff601b911a3c8453072d226e3add7d61ddf4b2cc47b410945ab95'


def evaluate(t,d,ages,absolute,relative,totals):
    check(t>0 and d>0 and (not ages or ages[0]<t))
    for x,y in zip(ages,ages[1:]):
        check(x<t and x<y)
        ordinary,scaled = safe(absolute,x,y),small(relative,x,y,d)
        votes = dict(risk=ordinary,scaled=scaled,both=ordinary and scaled,
                     either=ordinary or scaled,shorter=small(relative,9*x,9*y,10*d),
                     longer=small(relative,11*x,11*y,10*d))
        for mode,yes in votes.items():
            totals[mode].update(n=1,transition=int(t<=y),
                                correct=int(yes and t>y),excluded=int(yes and t<=y),
                                uncertain=int(not yes))


def score(folder):
    check(a.c.digest(live.DEST)==LOCK)
    saved=json.loads(live.DEST.read_bytes())
    check(saved['pins']==live.pins())
    absolute,_ = live.s.fit(folder)
    relative = tuple(map(Ratios,saved['tables']))
    parts = {}
    for part in ('test','r04','r06'):
        counts = Counter()
        totals = {k:Counter() for k in ('risk','scaled','both','either','shorter','longer')}
        rows = a.source(folder,part)
        for record in rows:
            for t,d,ages in list(live.segments(record,counts)):
                counts['with_comparison'] += int(len(ages)>1)
                evaluate(t,d,ages,absolute,relative,totals)
        for c in totals.values():
            check(c['n']==c['correct']+c['excluded']+c['uncertain'])
        parts[part]=dict(sessions=len(rows),counts=counts,totals=totals)
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),parts=parts,
                oracle_lane=True,phase_accuracy=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
