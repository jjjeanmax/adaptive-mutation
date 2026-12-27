"""Use validation alone to authorize refinements, then commit all masks."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import bounds224 as b
from bounds224 import HERE, a, c, check, verify_or_write
from phase_request_set_expansion import fixed
from phase_request_set_refine import NAMES, refine

SEAL = HERE/'sealed224d.json'


def pins():
    paths = (Path(__file__),HERE/'PLAN224D.md',HERE/'bounds224.py',
             a.LAB/'phase_request_set_refine.py',a.LAB/'phase_request_set_expansion.py',
             HERE/'score224.py',HERE/'sealed224b.json')
    return dict(models=c.pins(),added={x.name:a.c.digest(x) for x in paths})


def possible(known,coupled,n):
    out = [set() for _ in range(n)]
    for i,q in known:
        out[i].add(1<<q)
    for indices,values in coupled:
        for i,col in zip(indices,zip(*values,strict=True),strict=True):
            out[i].update(1<<q for q in col)
    check(all(out))
    return out


def eligible(examples):
    good = defaultdict(set)
    bad = set()
    counts = Counter()
    for family,triple,labels in examples:
        choice = refine(triple,())[1]
        if choice==triple[0]:
            continue
        counts['proposed'] += 1
        if any(triple[0]&truth and truth!=choice for truth in labels):
            bad.add(triple)
        if labels=={choice}:
            good[triple].add(family)
    result = sorted(t for t,groups in good.items() if len(groups)>=2 and t not in bad)
    counts.update(blocked=len(bad),supported=len(result))
    return result,counts


def validation(folder):
    models = (c.HandlerPhase(json.loads(c.short.MODEL.read_bytes())),*c.models())
    for i,rec in enumerate(a.source(folder,'validation')):
        known,coupled,info = b.split(rec)
        refs = possible(known,coupled,info['n'])
        events = list(c.f.p.timed(rec))
        for mode in c.f.p.MODES:
            tracker = c.OrderHistory()
            for (_,kind,options),labels in zip(c.f.p.examples(events,i,mode,tracker),refs,strict=True):
                yield rec['family'],fixed(options,kind,models),labels
            check(tracker.reason is None)


def convert(rows,allowed):
    for row in rows:
        t = row[:6:2]
        outputs = refine(t,allowed)
        check(all((y==t[0] or y.bit_count()==1 and y&t[0]==y) for y in outputs))
        check(t[0].bit_count()!=1 or outputs==(t[0],)*3)
        yield (*outputs,0)


def freeze(folder):
    stamp = pins()
    allowed,counts = eligible(validation(folder))
    known = frozenset(allowed)
    result = {}
    for key,rows in b.s.jobs():
        raw = bytes(v for out in convert(rows,known) for v in out)
        compressed = c.short.encode(raw)
        compressed[1] = len(rows)
        result[key] = compressed
    check(stamp==pins() and len(result)==1644)
    return dict(pins=stamp,allowed=allowed,calibration=counts,methods=list(NAMES),
                source=b.s.LOCK,jobs=result,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = freeze(Path(sys.argv[1]))
    print(result['calibration'],verify_or_write(SEAL,result,len(sys.argv)==3))
