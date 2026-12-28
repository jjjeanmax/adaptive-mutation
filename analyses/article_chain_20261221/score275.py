"""Audit the sealed task-start comparisons and verify all prior controls."""
from collections import Counter
import json
from pathlib import Path
import sys
import capture275 as c
from capture275 import a,verify_or_write,check,HERE,Comparison

LOCK='428fd0ae7d8fde131a3a17267384f05de92cf8b26e8bfcecdcdc88c015312fc7'
DEST=HERE/'score275.json'


def decode(record):
    buf,size,h=record
    raw=c.zlib.decompress(c.b64decode(buf,validate=True))
    check(a.pin(raw)==h and len(raw)==size)
    rows=iter(Comparison(*x) for x in zip(*[iter(raw)]*len(Comparison._fields),strict=True))
    for variables in c.schedule():
        group=[next(rows) for _ in range(2*variables[2])]
        for x in group:
            check(0<x.original<64 and x.evidence in (0,1))
            check(x.registered==x.original|x.evidence)
            check(x.known in (x.original,x.original|1) and x.first_cycle in (x.original,x.original|1))
        yield group
    check(next(rows,None) is None)


def measure(v,bit):
    return Counter(n=1,correct=int(v==bit),excluded=int(not v&bit),
                   ambiguous=int(v!=bit and bool(v&bit)))


def analyze(record):
    out={name:{'routine':Counter(),'alternative':Counter(),'pair':Counter()}
         for name in Comparison._fields[:-1]}
    for group in decode(record):
        for name,cells in out.items():
            failures=0
            for row in group:
                v=getattr(row,name)
                failures+=int(not v&1)
                cells['routine'].update(measure(v,1))
                cells['alternative'].update(measure(v,8))
                cells['pair'].update(n=1,both_right=int(v==1 and v==8),
                                     both_admissible=int(v&9==9),
                                     changed=int(v!=row.original),
                                     lost_routine=int(v!=1 and row.original==1),
                                     lost_alternative=int(v!=8 and row.original==8),
                                     marked=row.evidence)
            cells['routine'].update(schedules=1,failed=int(failures>0))
    return out


def evaluate():
    check(a.c.digest(c.DEST)==LOCK)
    data=json.loads(c.DEST.read_bytes())
    check(data['pins']==c.pins() and tuple(data['fields'])==Comparison._fields)
    old=json.loads(c.old.DEST.read_bytes())['other']
    results={}
    for case in c.CASES:
        results[case]=cells=analyze(data['cases'].pop(case))
        prefix='repeat' if case in c.FAULTS else case
        for arm in Comparison._fields[:-1]:
            row=cells[arm]
            for k in ('routine','alternative'):
                v=row[k]
                check(v['n']==17408==v['correct']+v['excluded']+v['ambiguous'])
            if arm!='registered':
                check(all(row['routine'][k]==old[prefix][arm][k]
                          for k in ('schedules','failed','n','correct','excluded')))
        if case in c.FAULTS:
            check(cells['registered']==cells['original'])
    check(not data['cases'])
    original=json.loads(c.prev.DEST.read_bytes())['records']
    runs=Counter()
    for key,(n,h) in data['archive'].items():
        buf,size,sha=original.pop(key)
        raw=c.zlib.decompress(c.b64decode(buf,validate=True))
        check(n==size and a.pin(raw)==sha and a.pin(raw[::len(c.prev.Prediction._fields)])==h)
        runs[key.partition('/')[2]]+=n
    check(not original and len(runs)==49 and set(runs.values())=={6088})
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),results=results,
                unchanged_archive=sum(runs.values()),modes=len(runs),independent_incidents=None,
                delivery=None,alternative_is_counterfactual=True)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,evaluate(),len(sys.argv)==2))
