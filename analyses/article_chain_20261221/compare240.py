"""Audit scheduled attempt assignments only after reproducing the prediction seals."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture240 as cap
from capture240 import ARMS, MODES, HERE, a, b, f, check, verify_or_write
import first240 as edge
from score138 import reference
from score199 import groups

DEST = HERE/'compare240.json'
LOCK = '6ae94b7aea1fb0678cc5b74a6d53316c495b053972eab2000eb373f1e04c521d'


def decode(blob):
    check(len(blob)%4 == 0)
    return list(zip(*[iter(blob)]*4, strict=True))


def cell(row, expected, q):
    mask, fixed, state, owner = row
    check(1<=mask<=63 and 1<=fixed<=63 and 0<=state<5)
    check((state==1)==bool(owner) and owner in (0,1,2))
    match = owner==expected
    right = mask==1<<q
    return dict(n=1, assigned=int(bool(owner)), mismatch=int(bool(owner) and not match),
                correct=int(right), linked=int(right and match), fixed=int(fixed==1<<q),
                unknown=int(mask==63), excluded=int(not mask & (1<<q)),
                wrong=int(not right and mask.bit_count()==1), conflict=int(state==3))


def meets(r, linked):
    field = 'linked' if linked else 'correct'
    return bool(r['n']) and 5*r[field]>=4*r['n'] and 20*r['excluded']<=r['n']


def compare(blob, refs, owners, heads, pairs, missing, key):
    rows = decode(blob)
    phases = [Counter() for q in range(6)]
    total, initial, changed, tied = (Counter() for _ in range(4))
    for j,(row,ref,expect) in enumerate(zip(rows,refs,owners,strict=True)):
        q = ref[3]
        entry = cell(row,expect,q)
        phases[q].update(entry)
        total.update(entry)
        if ref[5]:
            tied.update(entry)
        if j in missing:
            initial.update(entry)
        if row[0]!=key[j][0]:
            changed.update(entry)
            changed.update(old_correct=int(key[j][0]==1<<q),
                           old_excluded=int(not key[j][0] & (1<<q)))
    for q,l,r,_ in pairs:
        both = rows[l][0]==1 and rows[r][0]==1<<q
        total.update(pairs=1, both=int(both),
                     both_linked=int(both and all(rows[k][3]==owners[k] for k in (l,r))))
    first = Counter()
    for q,head in heads:
        first.update(changes=1)
        if head:
            check(all(refs[k][3]==q for k in head))
            right = all(rows[k][0]==1<<q for k in head)
            first.update(observed=1, correct=int(right),
                         linked=int(right and all(rows[k][3]==owners[k] for k in head)),
                         excluded=int(any(not rows[k][0] & (1<<q) for k in head)))
    return dict(phases=phases, total=total, changed=changed, first=first, tied=tied,
                unconfirmed_key=initial)


def joined(items):
    result = Counter()
    for item in items:
        result.update(item)
    return result


def summarize(ordered):
    phases = [joined(r['phases'][q] for r in ordered) for q in range(6)]
    out = {k:joined(r[k] for r in ordered)
           for k in ('total','first','tied','changed','unconfirmed_key')}
    check(out['total']['n']==6088 and out['total']['pairs']==524)
    check(out['first']['changes']==108 and out['first']['observed']==90)
    check(out['unconfirmed_key']['n']==160)
    full = [i for i,r in enumerate(ordered) if all(x['n'] for x in r['phases'])]
    check(full==[4,5,10,11])
    out.update(phases=phases, full=full)
    for linked,field in ((False,'mask'),(True,'linked')):
        out[field+'_phases'] = [q for q,r in enumerate(phases) if meets(r,linked)]
        out[field+'_runs'] = [i for i in full if all(meets(x,linked) for x in ordered[i]['phases'])]
    return out


def audit(root):
    check(a.c.digest(cap.DEST)==LOCK)
    columns,counts = cap.collect(root)
    check(cap.seal(columns,counts)==json.loads(cap.DEST.read_bytes()))
    arms = {(mode,arm):[] for mode in MODES for arm in ARMS}
    for i,r in enumerate(f.m.source(root)):
        refs = reference(r)
        owners = b.schedule(r['clients'])
        expected = [1+owners[e['request_id']] for e in r['events'] if edge.p.direct(e)]
        heads = [(c.phase,h['same_strict']) for c,h,_ in edge.cases(r,refs,Counter())]
        pairs,_ = groups(refs)
        for mode in MODES:
            previous = edge.forecast(edge.v.observations(r),i,mode)
            check([x[:2] for x in decode(columns[i,mode,'hidden'])]==[x[2] for x in previous])
            missing = {j for j,x in enumerate(previous) if not x[3]}
            key = [x[1] for x in previous]
            for arm in ARMS:
                row = compare(columns.pop((i,mode,arm)),refs,expected,heads,pairs,missing,key)
                arms[mode,arm].append(row)
    check(not columns)
    results = {m+'/'+n:rows for (m,n),rows in arms.items()}
    return dict(summary={k:summarize(rows) for k,rows in results.items()}, runs=results,
                forecasts=LOCK, clock='replay', original_assignment=None, delivery=None,
                corporate=None, code=a.c.digest(Path(__file__)), boundaries=a.c.digest(edge.DEST))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
