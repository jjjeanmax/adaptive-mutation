"""Descriptive finite sample ceilings for frozen observations. No prediction."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import reference_order146 as order
from live223 import HERE, a, check
from live223 import f, frozen, prior, TaskModel, verify_or_write
from phase_request_handler_history import signature, COUNT

WIDTHS = (0,1,4,12,48)


def optimum(groups,budgets,q):
    """Max correct singletons of a given phase, subject to all exclusion caps.

    A multivalued output can be replaced by the full set without reducing
    singleton success. A singleton not equal to q can be made full too.
    Hence the remaining choices over whole input classes form a 0/1 packing.
    """
    base = 0
    candidates = []
    forbidden = []
    for counts in groups:
        value = counts[q]
        if value==0:
            continue
        penalties = tuple(0 if k==q else v for k,v in enumerate(counts))
        if not any(penalties):
            base += value
        elif any(x>y for x,y in zip(penalties,budgets,strict=True)):
            forbidden.append(counts)
        else:
            candidates.append((value,penalties))
    paths = {(0,)*len(budgets):base}
    for v,price in candidates:
        for used,total in tuple(paths.items()):
            new = tuple(a+b for a,b in zip(used,price,strict=True))
            if all(x<=y for x,y in zip(new,budgets,strict=True)):
                paths[new] = max(paths.get(new,-1),total+v)
    return dict(correct=max(paths.values()),forbidden=sorted(forbidden))


def bound(cells,unknown):
    groups = sorted(tuple(c[q] for q in range(6)) for c in cells.values())
    totals = [unknown[q]+sum(x[q] for x in groups) for q in range(6)]
    minimum = [(4*n+4)//5 for n in totals]
    budgets = [n//20 for n in totals]
    result = [optimum(groups,budgets,q) for q in range(6)]
    unique = [sum(x[q] for x in groups if x[q]==sum(x)) for q in range(6)]
    return dict(n=totals,required=minimum,budgets=budgets,classes=len(groups),
                mixed=sum(sum(v>0 for v in x)>1 for x in groups),
                missing=[unknown[q] for q in range(6)],single_label=unique,
                maxima=result)


def encode(op,hist,width):
    if hist is None:
        return None
    primary = signature(hist,*op)
    # Only equality of services, anchored at the requested one. No absolute IDs.
    names = {op[1]:0}
    history = tuple((v,c,names.setdefault(k//COUNT,len(names)),k%COUNT)
                    for v,c,k in reversed(hist[-width:])) if width else ()
    return primary,history


def audit(root):
    order.provenance(root)
    old = frozen.previous()
    model = TaskModel(json.loads(f.MODEL.read_bytes()))
    result = {}
    for mode in frozen.MODES:
        samples = []
        for i,rec in enumerate(f.m.source(root)):
            name = f'{i}/{mode}'
            snap = frozen.replay(f.m.incoming(rec),i,mode,model,prior.decode(old[name]))[-1]
            for (op,hist,_),ref,tag in zip(snap,prior.reference(rec),order.ordering(rec),strict=True):
                samples.append((op,hist,ref[3],ref[4] if tag=='before' else ref[3]))
        check(len(samples)==6088)
        for width in WIDTHS:
            for index in (2,3):
                cells = defaultdict(Counter)
                unknown = Counter()
                for row in samples:
                    feature = encode(*row[:2],width)
                    (unknown if feature is None else cells[feature])[row[index]] += 1
                event = 'clock' if index==2 else 'order'
                result[f'{mode}/{event}/{width}'] = bound(cells,unknown)
    return dict(groups=result,pins=frozen.pins(),order=a.c.digest(Path(order.__file__)),
                script=a.c.digest(Path(__file__)),corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'bounds223.json',result,len(sys.argv)==3))
