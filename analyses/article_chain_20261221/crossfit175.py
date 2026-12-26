"""Fit one interval on TRAIN. VALIDATION may only disable the rule."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture168t as original
from capture168t import HERE,check,digest,read,save,c,PIN
from phase_request_crossing import PHASE,LIMIT


def pins():
    paths = (Path(__file__),HERE/'PLAN175B.md',c.model.LAB/'phase_request_crossing.py')
    return original.pins() | {v.name:digest(v) for v in paths}


def events(raw,labels):
    # The development archive has a single time-ordered stream, history
    # assigned retrospectively, no key changes, only strictly ordered tags.
    last,prior = {},-1
    for (tick,(_,key,(service,_),method),(after,_)),q in zip(raw,labels,strict=True):
        check(after==key and tick>prior and type(q) is int and q in range(6))
        if key in last:
            time,old,verb = last[key]
            if method==verb=='GET' and old!=service:
                yield tick-time,q
        last[key] = tick,service,method
        prior = tick


def split(folder,part):
    check(part in ('train','validation'))
    cells = defaultdict(Counter)
    for record in c.model.partition(folder,part):
        raw,labels,_ = c.model.w.p.assigned(record)
        cells[record['family']].update(events(raw,labels))
    check(len(cells)==18)
    return cells


def summary(events,cut):
    total = [0]*6
    hits = [0]*6
    for (gap,q),n in events.items():
        check(type(gap) is int and gap>0 and q in range(6) and n>0)
        total[q] += n
        if gap<=cut:
            hits[q] += n
    pos = total[1]
    neg = sum(total)-pos
    check(pos and neg)
    good,bad = hits[1],sum(hits)-hits[1]
    return dict(total=total,hits=hits,numerator=good*neg-bad*pos,denominator=pos*neg,
                allowed=(good*neg>bad*pos and bad*20<=neg))


def choose(cells):
    train = sum(cells.values(),Counter())
    for q in (0,1):
        supports = [sum(n for (_,value),n in cell.items() if value==q) for cell in cells.values()]
        check(sum(supports)>=10 and sum(v>0 for v in supports)>=2)
    grid = [(t,summary(train,t)) for t in range(10_000_000,LIMIT+1,10_000_000)]
    cut,full = max(grid,key=lambda item:item[1]['numerator'])
    remove = [summary(train-cells[name],cut) for name in sorted(cells)]
    return cut,full,remove,grid


def fit(folder):
    train = split(folder,'train')
    cutoff,full,leave,grid = choose(train)
    other = split(folder,'validation')
    check(not train.keys()&other.keys())
    validation = summary(sum(other.values(),Counter()),cutoff)
    ok = all(v['allowed'] for v in (full,*leave,validation))
    return dict(pins=pins(),base=PIN,trial=cutoff,cutoff=cutoff if ok else 0,
                train=full,validation=validation,leave=leave,grid=grid)


if __name__=='__main__':
    save('crossmodel175',fit(Path(sys.argv[1])),sys.argv[2:])
