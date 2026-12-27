"""Post-hoc timing audit of sealed 218B forecasts, with no change to the model.

The window from registration to the end of the task/request is a necessary
condition for application by the original consumer, not measured latency.
An ordered boundary tie changes only selection of the first observation.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import prefix218 as u
import score218b as s
from score218b import HERE, check, digest, save


def measure(mask, old, r):
    start, stop, _, q = r[:4]
    correct = mask == 1 << q
    gained = correct and mask != old
    check(stop >= start)
    return dict(n=1, correct=int(correct), excluded=int(not mask & (1 << q)),
                positive_window=int(start < stop),
                correct_with_window=int(correct and start < stop),
                gained=int(gained), gained_with_window=int(gained and start < stop),
                gained_at_return=int(gained and start == r[-1]))


def audit(root):
    check(digest(HERE/'sealed218b.json')==s.PIN)
    doc = s.p.c.read('sealed218b')
    check(doc['pins']==s.trial.pins())
    totals = defaultdict(Counter)
    for i,rec in enumerate(s.v.p.archives.m.source(root)):
        refs = u.h.reference(rec)
        views = u.two_views(rec,refs,u.order.ordering(rec))
        for mode in s.v.MODES:
            for case in ('clean','alternate'):
                base = None
                for method in s.METHODS:
                    name = f'{mode}/{i}/early/{case}/{method}'
                    values = s.decode(doc['jobs'][name]['masks'],len(refs))
                    key = f'{mode}/{case}/{method}/'
                    if base is None:
                        base = values
                    for j,r in enumerate(refs):
                        value = measure(values[j],base[j],r)
                        totals[key+'all'].update(value)
                        totals[key+'q'+str(r[3])].update(value)
                        for view,indices in views.items():
                            if j in indices:
                                totals[key+view].update(value)
                        if j in views['strict'] and j in views['ordered']:
                            totals[key+'common'].update(value)
                    if method=='union':
                        base = values   # Compare solo to union, not the original reset.
    for name,row in totals.items():
        view = name.split('/')[-1]
        if view in ('all','strict','ordered','common'):
            check(row['n']==dict(all=6088,strict=28,ordered=28,common=21)[view])
    return dict(sealed=s.PIN,counts=totals,baseline=dict(
        reset='reset', union='reset', solo='union'),measured_delivery=None)


if __name__=='__main__':
    save('onset218b',audit(Path(sys.argv[1])),sys.argv[2:])
