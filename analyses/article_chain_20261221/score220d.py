"""Grade the locked six-phase outputs, counting exclusions even in non-singletons."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capture220d as trial
from capture220d import c, check, HERE, SEAL, COLUMNS, b64decode, verify_or_write
import score208b as metrics

LOCK = '1a16c7aedc23cb83b06d32af20bd8803a153fd61303e544e10f826c7c0bbf80b'


def count(out,mask,old,label):
    check(1<=mask<=63 and 1<=old<=63 and 0<=label<6)
    bit = 1<<label
    correct,was = mask==bit,old==bit
    excluded = not mask&bit
    out.update(dict(n=1,correct=int(correct),excluded=int(excluded),
                    single_error=int(excluded and mask.bit_count()==1),
                    uncertain=int(mask.bit_count()>1),size=mask.bit_count(),
                    gained=int(correct and not was),lost=int(was and not correct),
                    new_exclusions=int(excluded and bool(old&bit)),
                    repaired=int(not excluded and not old&bit)))


def score(folder,root):
    doc = trial.freeze(folder,root)
    check(verify_or_write(SEAL,doc,False)==LOCK)
    jobs = doc['jobs']
    items = defaultdict(Counter)
    units,hits = defaultdict(set),defaultdict(set)
    dropped = Counter()
    for part in trial.PARTS:
        for i,rec in enumerate(trial.cases(folder,root,part)):
            if part=='r08b':
                refs = metrics.old.prior.b.reference(rec)
                labels = [r[3] for r in refs]
                first = metrics.old.prior.b.firsts(rec,refs)
                check(len(labels)==len(trial.data(rec,part)[0]))
            else:
                raw,labels,missing = c.ARCH.frozen.c.model.w.p.assigned(rec)
                check(raw==trial.data(rec,part)[0])
                first = {}
                dropped[part] += missing
            for mode in c.v.MODES:
                name = f'{part}/{mode}/{i}/pair'
                columns = [b64decode(x,validate=True) for x in jobs.pop(name)]
                for j,(y,row) in enumerate(zip(labels,zip(*columns,strict=True),strict=True)):
                    tags = ['all',f'q{y}']
                    if j in first:
                        tags.append(f'first_q{y}')
                    for tag in tags:
                        for col,mask in zip(COLUMNS,row,strict=True):
                            key = f'{part}/{mode}/{tag}/{col}'
                            count(items[key],mask,row[0],y)
                            units[key].add(rec['family'])
                            if not mask&(1<<y):
                                hits[key].add(rec['family'])
    check(not jobs and dropped=={'test':314})
    for key,v in items.items():
        part,mode,tag,col = key.split('/')
        baseline = items[f'{part}/{mode}/{tag}/base']
        check(v['n']==v['correct']+v['single_error']+v['uncertain'])
        check(v['correct']==baseline['correct']+v['gained']-v['lost'])
        check(v['excluded']==baseline['excluded']+v['new_exclusions']-v['repaired'])
        if tag=='all':
            check(v['n']==trial.N[part])
        if tag=='first_q1':
            check(v['n']==28)
        v['families'] = len(units[key])
        v['families_with_exclusion'] = len(hits[key])
    return dict(seal=LOCK,script=c.digest(Path(__file__)),rows=items,omitted=dropped,
                corporate=None,live=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    result = score(*map(Path,sys.argv[1:3]))
    print(verify_or_write(HERE/'score220d.json',result,len(sys.argv)==4))
