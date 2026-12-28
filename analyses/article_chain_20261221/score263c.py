"""Post-hoc tally against released references, after closing the timing archive."""
from collections import Counter, defaultdict
from statistics import median
import json
from pathlib import Path
import sys
import score263b as b

HERE = b.HERE
LOCK = '02fa9e111c2dac2e5b99bb6a14c20bd3348cde75ec65d222f91ff5d3c1c312af'
TIMING = 'e691005b239eacb1cd84e5256536601a237f5a6cece208a98dcdf11d14216878'


def on_time(t, end):
    return 0<=t<min(end,250000000)


def tally(rows, labels):
    timing = defaultdict(Counter)
    elapsed = defaultdict(list)
    for x,y,mode,old,sent,messages,cut,(answer,mask),compatibility,applied,end,total in rows:
        prior,target = labels[x],labels[y]
        b.check(compatibility=='compatible' and total==8355840)
        useful = answer==target and on_time(applied,end)
        err = answer not in ('unknown',target)
        relevant = next(((s,e) for s,e in zip(sent,messages,strict=True)
                         if e[:2]==[2,'work']),None)
        for tag in ('all','change' if prior!=target else 'unchanged'):
            out = timing[mode+'/'+tag]
            out.update(rows=1,correct=int(answer==target),unknown=int(answer=='unknown'),
                       wrong=int(err),timely=int(useful),late_correct=int(answer==target and not useful),
                       carry_correct=int(old==target),carry_error=int(old not in (target,'unknown')),
                       carry_unknown=int(old=='unknown'),restored=int(mask==17),
                       received=int(relevant is not None))
            if relevant:
                (_,issued),(_,_,arrival,_) = relevant
                out['issued_before_end'] += int(issued<min(end,250000000))
                out['received_before_end'] += int(arrival<min(end,250000000))
        elapsed[mode+'/sum'].append(end)
        if relevant:
            (begin,issued),(_,_,arrival,_) = relevant
            elapsed[mode+'/compute'].append(issued-begin)
            elapsed[mode+'/transit'].append(arrival-issued)
            elapsed[mode+'/issue_from_start'].append(issued)
            elapsed[mode+'/receive_from_start'].append(arrival)
            elapsed[mode+'/apply_from_start'].append(applied)
    return dict(tally=timing,ns={k:[min(v),median(v),max(v)] for k,v in elapsed.items()})


def score(folder):
    groups,arms = b.samples(folder,HERE/'forecasts263c.json',LOCK)
    stats = b.compare(groups,arms)
    raw = (HERE/'timing263c.json').read_bytes().replace(b'\r\n',b'\n')
    b.check(b.sha(raw)==TIMING)
    rows = json.loads(raw)['rows']
    labels = {row[0]:row[4] for group in groups.values() for row in group}
    stats.update(retrospective=True,timing=tally(rows,labels),seal=LOCK,measurement=TIMING)
    stats.pop('delivery')
    return stats


if __name__=='__main__':
    b.check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    b.save(score(Path(sys.argv[1])),HERE/'score263c.json',len(sys.argv)==3)
