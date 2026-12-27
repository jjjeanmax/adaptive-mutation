"""Post hoc separation of losses on the same recorded clock, no new trials."""
from collections import Counter
import json
from pathlib import Path
import sys
import score243f as s
from score243f import h, check, r

OUT = h.HERE/'latency243f.json'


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
        for i,labels in enumerate(truth):
            def rows(method):
                prefix = f'{i}/{mode}/{repeat}/{size}/'
                (log,_),_ = data[prefix+method]
                return [(s.v.Head(*hd),s.v.Row(*row)) for hd,entries in log for row in entries]
            controls = [rows(k) for k in h.ARMS if '/' in k]
            check(len(controls)==4)
            for q,(d,x),*rest in zip(labels,rows(arm),*controls,strict=True):
                limit = min(row.used for _,row in rest)
                limits.append(limit)
                cost.append(d.chosen)
                post.append(d.published-d.chosen)
                groups.append(x.used)
                c[reason(x,limit,d,1<<q)] += 1
        total = summary['stats']['total']
        check(sum(c.values())==total['n'] and c['correct']==total['strict'])
        check(c['phase']==total['n']-total['correct'])
        result[key] = dict(counts=c, median2_ns=dict(earliest=s.median2(limits),
            own=s.median2(groups), chosen=s.median2(cost), publishing=s.median2(post)))
    return dict(records=s.LOCK, scores=h.old.a.c.digest(s.OUT),
                post_hoc=True, summaries=result)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
