"""Grade two refinements, then compute an explicitly retrospective upper bound."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture220e as e
from capture220e import d, c, check, HERE, verify_or_write
from score220d import count, metrics

LOCK = '2d0bd19f6f280ec34f2378da4334516bf3accad998519dc42d66205f9fe8d6e9'


def hindsight(rows):
    # Labels enter only this diagnostic. Never use as a prospective forecast.
    unsafe = set()
    for feature,b,s,_,y,_,_ in rows:
        bit = 1<<y
        if b&bit and not s&bit:
            unsafe.add((feature,b))
    return [b if (k,b) in unsafe else s for k,b,s,*_ in rows]


def results(rows):
    out = defaultdict(Counter)
    fam,hits = defaultdict(set),defaultdict(set)
    for (feature,b,s,t,y,first,f),upper in zip(rows,hindsight(rows),strict=True):
        tags = ['all',f'q{y}']
        if first:
            tags.append(f'first_q{y}')
        for name,val in (('base',b),('single',s),('supported',t),('retrospective',upper)):
            check(val==b or (b&val and val.bit_count()==1 and b.bit_count()>1))
            for tag in tags:
                k = tag+'/'+name
                count(out[k],val,b,y)
                fam[k].add(f)
                if not val&(1<<y):
                    hits[k].add(f)
    for k,z in out.items():
        check(z['lost']==z['repaired']==0)
        if k.endswith('/retrospective'):
            check(z['new_exclusions']==0)
        z['families'] = len(fam[k])
        z['families_with_exclusion'] = len(hits[k])
    return out


def score(folder,root):
    seal,jobs = e.freeze(folder,root)
    check(verify_or_write(e.SEAL,seal,False)==LOCK)
    dropped = Counter()
    output = {}
    for part in d.PARTS:
        groups = defaultdict(list)
        for i,rec in enumerate(d.cases(folder,root,part)):
            if part=='r08b':
                refs = metrics.old.prior.b.reference(rec)
                labels = [r[3] for r in refs]
                first = metrics.old.prior.b.firsts(rec,refs)
            else:
                _,labels,missing = c.ARCH.frozen.c.model.w.p.assigned(rec)
                dropped[part] += missing
                first = {}
            for mode in c.v.MODES:
                rows = jobs.pop(f'{part}/{mode}/{i}/pair')
                for j,(row,y) in enumerate(zip(rows,labels,strict=True)):
                    groups[mode].append((*row,y,j in first,rec['family']))
        for mode,group in groups.items():
            check(len(group)==d.N[part])
            for k,cell in results(group).items():
                output[part+'/'+mode+'/'+k] = cell
    check(not jobs and dropped=={'test':314})
    return dict(seal=LOCK,script=c.digest(Path(__file__)),rows=output,omitted=dropped,
                corporate=None,live=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    result = score(*map(Path,sys.argv[1:3]))
    print(verify_or_write(HERE/'score220e.json',result,len(sys.argv)==4))
