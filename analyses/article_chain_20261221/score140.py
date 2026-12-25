"""Audit only already sealed predictions. Routine is a conditional reference."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import outside140 as e
from outside140 import PACKAGES, MODES, COLUMNS, check, digest, HERE, read, save

PIN = '3b2c74c5682dfcc859a357c2fee5965e676ef087072827ca2277386fe77c6dd2'
ACTIVE = (2,4,8,16,32)


def tape():
    check(digest(HERE/'trace140.json') == PIN)
    t = read('trace140')
    check(t['files'] == e.pins() and tuple(t['columns']) == COLUMNS)
    rows = e.p.unpack(t['predictions'])
    check(sha256(e.p.pack(rows)).hexdigest() == t['sha256'])
    return rows


def metrics(values):
    masks = Counter(values)
    n = sum(masks.values())
    active = sum(masks[a] for a in ACTIVE)
    check(n > 0 and all(m in (1,63,*ACTIVE,*(q+1 for q in ACTIVE)) for m in masks))
    return dict(tasks=1, any_active=int(active>0), all_routine=int(masks[1]==n),
                n=n, q0=masks[1], active=active, ambiguous=n-active-masks[1],
                wide=masks[63], **{'q'+str(i):masks[1<<i] for i in range(1,6)})


def other_prefix(seq, templates):
    # Longest pre-result match to *any* other-package template after deliberately
    # discarding the binding. All completed steps must match. No flexible reads.
    best = 0
    for template in templates:
        for i,(current,prior) in enumerate(zip(seq,template),1):
            if current[:2] != prior[:2]:
                break
            best = max(best,i)
            if current[2] != prior[2]:
                break
    return best


def tags(pkg, seq, doc, old):
    methods = {x[0] for x in seq}
    yield pkg
    if pkg not in PACKAGES:
        return
    yield 'azure'
    yield 'all2xx' if all(200<=x[2]<300 for x in seq) else 'other_status'
    yield 'mixed' if len(methods)>1 else next(iter(methods))
    yield 'missing' if not doc else ('same' if seq==doc.steps else 'changed')
    yield 'known_sequence' if seq in old[pkg] else 'new_sequence'
    if any(400<=x[2]<500 for x in seq):
        yield 'with4xx'
    if len(seq)==1:
        yield 'one'
    if len(seq)>1000:
        yield 'long'
    else:
        yield 'without_long'


def summary(folder,root):
    import risk140
    t = tape()
    old = {n:set(e.azure(folder,n+'prior').values()) for n in PACKAGES}
    wrong = {n:set().union(*(old[k] for k in PACKAGES if k!=n)) for n in PACKAGES}
    metrics_by_group = defaultdict(Counter)
    tie = Counter()
    seen = defaultdict(set)
    confusion = Counter()
    unique_pairs = set()
    for key,seq,doc,version in e.cases(folder):
        pkg = key.split('/')[0]
        record = t.pop(key)
        check(set(record) == set(MODES))
        groups = list(tags(pkg,seq,doc,old))
        if (pkg,seq) not in seen:
            groups.append('unique_'+pkg)
            if pkg in PACKAGES:
                groups.append('unique_azure')
        previous = doc.steps if doc else None
        seen[pkg,seq].add(previous)
        if pkg in PACKAGES:
            if (pkg,seq,previous) not in unique_pairs:
                groups.append('unique_pair')
            unique_pairs.add((pkg,seq,previous))
            end = other_prefix(seq,wrong[pkg])
            confusion.update(dict(tasks=1,n=len(seq),prefix=end,any=int(end>0),
                                  full=int(end==len(seq)),matched_active=sum(
                                      r[1] in ACTIVE for r in record['clean'][:end])))
        if pkg=='agent':
            other = t[key.replace('agent/','ties/')]
            for mode in MODES:
                tie[mode] += sum(a!=b for a,b in zip(record[mode],other[mode],strict=True))
        for mode,rows in record.items():
            check(len(rows)==len(seq))
            for col,values in zip(COLUMNS,zip(*rows,strict=True),strict=True):
                result = metrics(values)
                for tag in groups:
                    metrics_by_group[f'{tag}/{mode}/{col}'].update(result)
    check(not t)
    return dict(trace=PIN, groups=metrics_by_group, tie_changes=tie, other_package=confusion,
                multiple_priors=sum(len(versions)>1 for versions in seen.values()),
                risk=risk140.measure(root,set().union(*old.values())))


if __name__ == '__main__':
    save('result140',summary(Path(sys.argv[1]),Path(sys.argv[2])),sys.argv[3:])
