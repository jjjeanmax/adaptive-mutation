"""Record possible continuations in development partitions only."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capture230d as h
from capture230d import HERE, a, check, verify_or_write
from phase_request_competing_transfer import continuation, GAP, TAIL
from phase_request_handler_history import handler


RULES = HERE/'continuations231.json'


def examples(seq):
    # A missing complete operation means that the penultimate visible
    # prefix may actually have ended two calls before this arrival.
    at,kind = seq[-1]
    for distance in (1,2):
        before = seq[:-distance]
        if not before or at-before[-1][0]>GAP:
            continue
        for n in range(1,min(TAIL,len(before))+1):
            yield tuple(row[1] for row in before[-n:]),kind,distance


def develop(folder):
    seen = defaultdict(set)
    masks = defaultdict(lambda:[0,0,0])
    counts = Counter()
    for part in ('train','validation'):
        for rec in a.source(folder,part):
            histories = [[],[]]
            owners = a.ARCH.p.targets(rec)
            family = str(rec['family'])
            for t,j,e in a.ARCH.p.events(rec):
                if e['target']=='peer':
                    continue
                counts[part]+=1
                lane,_ = owners[j]
                if lane is None:
                    histories = [[],[]]
                    continue
                at = round(t*1e9)
                kind = handler(e['method'],e['path'])
                check(kind)
                seq = histories[lane]
                if seq and at-seq[-1][0]>GAP:
                    seq.clear()
                seq.append((at,kind))
                del seq[:-TAIL-2]
                for prefix,current,d in examples(seq):
                    if d==1 and part=='train':
                        seen[prefix].add(family)
                    start = 2 if d==2 else int(part!='train')
                    for i in range(start,3):
                        masks[prefix][i] |= 1<<current
        check(counts[part]==a.N[part])
    rows = [[list(k),len(v),*masks[k]] for k,v in sorted(seen.items())]
    check(len(continuation(rows))==len(rows))
    return dict(counts=counts,rows=rows,script=a.c.digest(Path(__file__)),
                plan=a.c.digest(HERE/'PLAN231.md'))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(RULES,develop(Path(sys.argv[1])),len(sys.argv)==3))
