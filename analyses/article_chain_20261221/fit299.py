"""Build a continuation dictionary using only R05 train and validation."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import study295d as d
from study295d import cap, check, HERE
from phase_request_handler_history import handler
import phase_request_sequence_support as s

a = cap.a
DEST = HERE/'model299.json'
PARTS = ('train','validation')


def subtype(path):
    return {'/handoff':'H','/relay':'J'}.get(path)


def rows(rec, counts):
    labels = a.ARCH.p.targets(rec)
    last = {}
    for at,j,item,status in a.timeline(rec):
        if j is None:
            if item in last:
                observed = last[item]
                check(observed[3] == status and not observed[4])
                observed[4] = True
            continue
        lane, phase = labels[j]
        if lane is None:
            last.clear()
            counts['ambiguous'] += 1
            continue
        method,service = item
        path = rec['events'][j]['path']
        op = s.symbol(handler(method,path),subtype(path))
        prior = ''
        if lane in last:
            stamp,site,hist,_,ready = last[lane]
            if ready and site == service and 0 < at-stamp <= s.WINDOW:
                prior = hist
        if op != '?':
            counts['usable'] += 1
            yield s.signatures(prior, op), phase if lane else 0
        else:
            counts['unknown'] += 1
        last[lane] = [at,service,s.extend(prior,op,status),status,False]


def fit(records, counts):
    support = defaultdict(Counter)
    for rec in records:
        counts['records'] += 1
        seen = defaultdict(set)
        for keys, label in rows(rec,counts):
            for view,key in zip(s.VIEWS,keys,strict=True):
                for i in range(0,len(key),2):
                    seen[view,key[i:]].add(label)
        for key,labels in seen.items():
            support[key].update(labels)
            support[key]['runs'] += 1
    return support


def combine(left, right):
    tables = {name:{} for name in s.VIEWS}
    for key in sorted(left.keys() & right.keys()):
        x,y = left[key],right[key]
        if min(x['runs'],y['runs']) < 2:
            continue
        votes = [x[q]+y[q] for q in range(6)]
        mask = sum(1<<q for q,v in enumerate(votes) if v)
        modal = sum(1<<q for q,v in enumerate(votes) if v == max(votes))
        view, pattern = key
        tables[view][pattern] = [mask,modal,x['runs'],y['runs'],votes]
    return tables


def build(folder):
    counts = {part:Counter() for part in PARTS}
    tables = combine(*(fit(a.source(folder,p),counts[p]) for p in PARTS))
    check(all(k['records']==36 for k in counts.values()))
    pins = {p.name:a.c.digest(p) for p in
            (HERE/'PLAN299.md', Path(s.__file__), Path(__file__), Path(a.__file__))}
    return dict(counts=counts,tables=tables,pins=pins)


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc = build(Path(sys.argv[1]))
    print(doc['counts'], {k:len(v) for k,v in doc['tables'].items()})
    print(cap.verify_or_write(DEST,doc,len(sys.argv)==3))
