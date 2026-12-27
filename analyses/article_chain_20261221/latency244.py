"""Post hoc separation of losses on the same recorded clock, no new trials."""
from collections import Counter
import json
from pathlib import Path
import sys
import score244 as s
from score244 import h, check, r
from score243f import median2

OUT = h.HERE/'latency244.json'


def reason(row, limit, header, bit):
    if row.sent_main!=bit:
        return 'phase'
    if header.chosen>=limit:
        return 'compute'
    if header.published>=limit:
        return 'publication'
    if not row.hit:
        return 'miss'
    if row.selected>=limit:
        return 'read'
    if row.selected>=row.used or row.done>=s.g.LIMIT:
        return 'own'
    check(row.main==bit)
    return 'correct'


def earliest(header, first_probe, row, limit, bit):
    """Generous ceiling at fixed clocks even with a free decision and copy."""
    return (row.sent_main==bit and row.done<s.g.LIMIT and
            max(header.sent,first_probe)<min(row.used,limit))


def audit(root):
    data = s.load()['records']
    measured = json.loads(s.OUT.read_bytes())
    check(measured['program']==h.old.a.c.digest(Path(s.__file__)))
    r.old.edge.order.provenance(root)
    truth = [[ref[3] for ref in r.old.reference(rec)] for rec in h.old.h.f.m.source(root)]
    result = {}
    for key,summary in measured['totals'].items():
        mode,size,repeat,arm = key.split('/')
        c = Counter(dict.fromkeys(('phase','compute','publication','miss','read','own','correct'),0))
        groups,limits,cost,post = [],[],[],[]
        ideal = [0]*6
        late = []
        for i,labels in enumerate(truth):
            def rows(method):
                prefix = f'{i}/{mode}/{repeat}/{size}/'
                (log,_),_ = data[prefix+method]
                return [(s.v.Head(*hd),s.v.Row(*row)) for hd,entries in log for row in entries]
            controls = [rows(k) for k in h.ARMS if '/' in k]
            check(len(controls)==4)
            measured_rows = rows(arm)
            first = {}
            for d,x in measured_rows:
                first[d.serial] = min(first.get(d.serial,x.half),x.half)
            for q,(d,x),*rest in zip(labels,measured_rows,*controls,strict=True):
                limit = min(row.used for _,row in rest)
                possible = earliest(d,first[d.serial],x,limit,1<<q)
                ideal[q] += int(possible)
                check(possible or not s.cell(x,q,limit)['strict'])
                limits.append(limit)
                cost.append(d.chosen)
                post.append(d.published-d.chosen)
                groups.append(x.used)
                cause = reason(x,limit,d,1<<q)
                c[cause] += 1
                if (arm=='direct' and size=='65536' and q==3 and
                    i in (4,5,10,11) and not measured['runs'][key][i]['passed']
                    and cause not in ('correct','phase')):
                    late.append(dict(run=i,serial=d.serial,cause=cause,chosen=d.chosen,
                                     published=d.published,last_probe=max(x.probe1,x.probe2),
                                     used=x.used,limit=limit))
        total = summary['stats']['total']
        check(sum(c.values())==total['n'] and c['correct']==total['strict'])
        check(c['phase']==total['n']-total['correct'])
        result[key] = dict(counts=c, q3_misses_failed_full=late, free_after_send=ideal, median2_ns=dict(earliest=median2(limits),
            own=median2(groups), chosen=median2(cost), publishing=median2(post)))
    return dict(records=s.LOCK, scores=h.old.a.c.digest(s.OUT),
                post_hoc=True, summaries=result)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
