"""Join the archived reference only after reproducing the separate 241 seals."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture241 as cap
from capture241 import a, check, HERE, MODES, ARMS, f, verify_or_write
import compare240 as old
import limits240 as bounds

LOCK = '5d0b43f2e92becac8b471dae69333c61ee4a36bdd90e09176f3693e5aa168004'
DEST = HERE/'compare241.json'


def compare_run(blob, refs, expected, heads, pairs, missing, key, full, absent):
    row = old.compare(blob,refs,expected,heads,pairs,missing,key)
    transition = [Counter() for q in range(6)]
    for x,r,uncertain,ref,owner in zip(old.decode(blob),old.decode(full),
            old.decode(absent),refs,expected,strict=True):
        q = ref[3]
        mask = 1<<q
        success = x[3]==owner and x[0]==mask
        control = uncertain[3]==owner and uncertain[0]==mask
        transition[q].update(n=1, gained=int(success and not control),
            lost=int(not success and control), missing_link=int(x[3]==0),
            exclusion_added=int(bool(uncertain[0]&mask) and not x[0]&mask),
            wrong_link=int(bool(x[3]) and x[3]!=owner),
            same_as_full=int(r==x), recovered=int(x[3]==owner and not uncertain[3]))
    return row, transition


def audit(root):
    check(a.c.digest(cap.DEST)==LOCK)
    columns, frozen = cap.sealed(root)
    check(frozen==json.loads(cap.DEST.read_bytes()))
    baseline = HERE/'compare240c.json'
    check(a.c.digest(baseline)==bounds.PIN)
    prior = json.loads(baseline.read_bytes())
    logs = {m+'/'+n:[] for m in MODES for n in ARMS}
    diff = {k:[Counter() for _ in range(6)] for k in logs}
    for i,r in enumerate(f.m.source(root)):
        refs = old.reference(r)
        owners = old.b.schedule(r['clients'])
        expected = [1+owners[e['request_id']] for e in r['events'] if old.edge.p.direct(e)]
        heads = [(c.phase,h['same_strict']) for c,h,_ in old.edge.cases(r,refs,Counter())]
        pairs,_ = old.groups(refs)
        for mode in MODES:
            previous = old.edge.forecast(old.edge.v.observations(r),i,mode)
            missing = {j for j,x in enumerate(previous) if not x[3]}
            key = [x[1] for x in previous]
            full = columns[i,mode,'both']
            absent = columns[i,mode,'missing']
            for arm in ARMS:
                tag = mode+'/'+arm
                row,change = compare_run(columns.pop((i,mode,arm)),refs,expected,heads,
                                         pairs,missing,key,full,absent)
                for q,v in enumerate(change):
                    diff[tag][q].update(v)
                logs[tag].append(row)
    check(not columns)
    ceilings = {}
    for tag,group in logs.items():
        control = prior['runs'][tag.split('/')[0]+'/loss']
        ceilings[tag] = []
        for i,row in enumerate(group):
            cells = [bounds.counts(p) for p in row['phases']]
            changes = [r['linked']-s.get('linked',0)
                       for r,s in zip(row['phases'],control[i]['phases'],strict=True)]
            ceilings[tag].append(dict(limits=cells,linked_change=changes))
        for q,p in enumerate(diff[tag]):
            check(sum(r['linked_change'][q] for r in ceilings[tag])==p['gained']-p['lost'])
    return dict(summary={k:old.summarize(rows) for k,rows in logs.items()}, runs=logs,
                compared_to_loss=diff, ceilings=ceilings, forecasts=LOCK,
                baseline=bounds.PIN, clock='replay', original_assignment=None, delivery=None,
                corporate=None, code=a.c.digest(Path(__file__)), boundaries=a.c.digest(old.edge.DEST))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
