"""Sensitivity check on application errors, using independent order constraints from 146."""
from collections import defaultdict, Counter
from pathlib import Path
import sys
import reference_order146 as order
import errors209 as err
from errors209 import s,check,live,t,p,v,digest,HERE,old


def audit(root):
    check(digest(HERE/'live209.json')==s.PIN and digest(HERE/'score209.json')==err.SCORE)
    order.provenance(root)
    stats = Counter()
    records = p.c.read('live209')['records']
    expected = p.c.read('score209')['counts']
    frozen = p.c.read('sealed206')['jobs']
    validation = p.c.read('sealed209')['records']
    cells = defaultdict(Counter)
    seq = 0
    for i,rec in enumerate(v.p.archives.m.source(root)):
        groups = p.source(rec)[1]
        refs = old.prior.b.reference(rec)
        tags = order.ordering(rec,stats=stats)
        check(len(tags)==len(refs))
        for mode in v.MODES:
            key = f'{mode}/{i}/pair'
            forecast = old.predictions(frozen[key],len(refs))
            row = records.pop(key)
            chosen,w,_ = s.join(row,groups,seq,forecast,validation[key]['prepared'])
            seq += 1
            for j,ref in enumerate(refs):
                label = ref[3]
                alt = ref[4] if tags[j]=='before' else label
                for slot,name in (('parallel','original'),('early','prepared')):
                    mask = chosen[slot][j]
                    seen,timely,control = w[slot][j]
                    for view,q in (('primary',label),('ordered',alt)):
                        y = 1<<q
                        errmask = not mask&y
                        hit = mask==y and seen and timely
                        d = cells[f'{mode}/{name}/{view}']
                        d.update(n=1,correct=int(hit),excluded=int(errmask),
                                 before_control=int(hit and control),
                                 excluded_control=int(errmask and timely and control),
                                 issued_correct=int(forecast[j]==y),
                                 issued_excluded=int(not forecast[j]&y),
                                 changed_label=int(label!=alt),
                                 error_on_changed_label=int(errmask and label!=alt))
    for k,sub in expected.items():
        tab = cells[k+'/primary']
        check(all(tab[x]==sub['all'][x] for x in ('n','excluded','correct','issued_correct','issued_excluded')))
    check(not records and stats['changes']==108 and stats['outside']==8)
    return dict(capture=s.PIN,score=err.SCORE,counts=cells,stats=stats)


if __name__=='__main__':
    t.save('order209',audit(Path(sys.argv[1])),sys.argv[2:])
