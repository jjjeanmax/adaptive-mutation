"""Audit the restricted forecast as a pure widening of the frozen source policy."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture240c as later
import compare240 as old
from compare240 import HERE, a, cap, f, b, edge, ARMS, MODES, check, verify_or_write

DEST = HERE/'compare240c.json'
LOCK = 'f2ae2da87ef2fa110ea8ccd0b3a863fa6161115f9c47be78d79e52a462530289'


def compare(q, orig, revised):
    check(orig[2:]==revised[2:])
    if orig[:2]==revised[:2]:
        return Counter()
    check(revised[:2]==(63,63) and revised[2]==1)
    return Counter(changed=1, restored=int(not orig[0] & (1<<q)),
                   lost=int(orig[0]==1<<q), fixed_lost=int(orig[1]==1<<q))


def freeze(root):
    check(a.c.digest(later.DEST)==LOCK and a.c.digest(cap.DEST)==old.LOCK)
    newer,sealed = later.sealed(root)
    check(sealed==json.loads(later.DEST.read_bytes()))
    older,counts = cap.collect(root)
    check(cap.seal(older,counts)==json.loads(cap.DEST.read_bytes()))
    return older,newer


def audit(root):
    older,newer = freeze(root)
    logs = {mode+'/'+arm:[] for mode in MODES for arm in ARMS}
    diff = {k:[Counter() for q in range(6)] for k in logs}
    for i,r in enumerate(f.m.source(root)):
        refs = old.reference(r)
        owners = b.schedule(r['clients'])
        expected = [1+owners[e['request_id']] for e in r['events'] if edge.p.direct(e)]
        heads = [(c.phase,h['same_strict']) for c,h,_ in edge.cases(r,refs,Counter())]
        pairs,_ = old.groups(refs)
        for mode in MODES:
            previous = edge.forecast(edge.v.observations(r),i,mode)
            missing = {j for j,x in enumerate(previous) if not x[3]}
            key = [x[1] for x in previous]
            for arm in ARMS:
                tag = mode+'/'+arm
                before,after = (x.pop((i,mode,arm)) for x in (older,newer))
                for ref,orig,revised in zip(refs,old.decode(before),old.decode(after),strict=True):
                    q = ref[3]
                    diff[tag][q].update(compare(q,orig,revised))
                logs[tag].append(old.compare(after,refs,expected,heads,pairs,missing,key))
    check(not older and not newer)
    return dict(summary={k:old.summarize(rows) for k,rows in logs.items()}, runs=logs,
                differences=diff, forecasts=LOCK, previous=old.LOCK, clock='replay',
                original_assignment=None, delivery=None, corporate=None,
                code=a.c.digest(Path(__file__)), previous_grader=a.c.digest(Path(old.__file__)))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
