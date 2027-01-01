"""Identify the limits of the reduced input. This uses retrospective reference labels."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture438b import c,require,load


def audit():
    marked = Counter()
    coverage = Counter()
    calls = 0
    for name,_,row,rec in c.inputs(False):
        events = c.ref.direct(row)
        links = c.ref.compatibility(events,row['clients'])
        valid = [False,False]
        issue = [None,None]
        gaps = [set(),set()]
        seen = [None,None]
        i = 0
        for index,e in sorted(c.calls(row).items(),key=lambda x:x[1]['received_s']):
            who = links[index][0]
            if who not in c.ref.ACTORS:
                for gap in gaps:
                    gap.add((c.operation(e),e['status']))
                coverage['removed'] += 1
                continue
            r = rec['rows'][i]
            require(e['received_s']==r[7] and r[5]==who)
            side = ('legit','agent').index(who)
            i += 1
            op,code = c.operation(e),r[4]
            require(op==c.a.operation(r) and code==e['status'])
            if valid[side] and op in 'CHJR':
                coverage['session'] += 1
                if issue[side]:
                    coverage['hidden_open'] += 1
                if r[6]==1:
                    marked['total'] += 1
                    marked['first'] += int(seen[side]!=1)
                    if gaps[side]:
                        marked['after_gap'] += 1
                    uncertain = any(v in (401,409) for _,v in gaps[side])
                    if uncertain:
                        marked['after_possible_loss'] += 1
                    if seen[side]!=1:
                        marked['first_after_gap'] += int(bool(gaps[side]))
                        marked['first_after_possible_loss'] += int(uncertain)
                        marked['first_with_possible_registry'] += int(any(u=='G' for u,v in gaps[side]))
                        marked['first_with_possible_opening'] += int(any(u=='O' for u,v in gaps[side]))
            if op in 'GO':
                valid[side] = op=='O' and code==200
                issue[side] = (i-1)%32<4
                gaps[side].clear()
            seen[side] = r[6]
        require(i==len(rec['rows']))
        calls += i
    require(calls==202466 and coverage['session']==54660 and coverage['removed']==2320)
    return dict(calls=calls,coverage=coverage,reference_q1_with_session=marked)


if __name__=='__main__':
    require(sys.argv[1:] in (['--verify'],['--calculate']))
    doc = audit()
    if sys.argv[1]=='--verify':
        require(load('audit439.json')==doc)
    else:
        with (HERE/'audit439.json').open('w',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    print(doc)
