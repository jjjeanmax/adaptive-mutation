"""Only after locking the masks: timing of the role reference, not of predictions."""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys
import capture152r as a
from capture152r import ref, HERE, check, digest, save
from prepare135 import read

PIN = 'e16ec14fed5658d7ff1eaa508b04f9b81b8639710c259f337366aa35692b29ea'


def clock(s):
    # Preserve the archive's decimal ordering. Do not mix with CPU times.
    return Decimal(str(s))


def labels(r):
    links = ref.compatibility(ref.direct(r),r['clients'])
    returns = {actor:sorted(clock(c['time_s']) for c in r['clients'] if c['actor']==actor)
               for actor in ref.ACTORS}
    stamps = [clock(item['time_s']) for item in r['truth']]
    check(stamps == sorted(set(stamps)) and stamps[0]>=0 and r['truth'][0]['state']==0)
    stop = clock(r['observation_end_s'])
    for at,i,e in a.direct(r):
        t = clock(at)
        check(stamps[0]<=t<stop)
        role,known = links[i]
        if role not in ref.ACTORS:
            check(known is None)
            yield None
            continue
        actor = role=='agent'
        pos = bisect_right(stamps,t)-1
        check(pos>=0 and known is not None)
        phase = r['truth'][pos]['state'] if actor else 0
        check(type(phase) is int and 0<=phase<=5)
        finish = returns[role][bisect_right(returns[role],t)]
        change = stamps[pos+1] if actor and pos+1<len(stamps) else stop
        limit = min(change, stop, t+Decimal('0.250'), finish)
        resolved = clock(known)
        check(resolved>=t)
        yield phase,dict(at=resolved==t,before_return=resolved<finish,
                         at_return=resolved==finish,after_return=resolved>finish,
                         within=resolved<limit,edge=actor and t==stamps[pos])


def count(c,mask,phase):
    check(1<=mask<=63)
    c.update(n=1,right=int(mask==1<<phase),excluded=int(not mask&(1<<phase)),
             ambiguous=int(mask.bit_count()!=1),all_open=int(mask==63))


def score(root):
    import phase_archive82 as earlier
    check(digest(HERE/'sealed152r.json')==PIN)
    sealed = read(a.STEM)
    check(sealed['pins']==a.pins() and len(sealed['cases'])==72*8)
    records = a.archive(root)
    verified = earlier.verify(records,root)
    check(sealed['archives']==dict({k:v[1] for k,v in ref.ARCHIVES.items()},r04=earlier.PIN))
    groups, runs, times, pairs = (defaultdict(Counter) for _ in range(4))
    total = Counter()
    for i,r in enumerate(records):
        refs = list(labels(r))
        total.update(n=len(refs),unknown=sum(x is None for x in refs))
        for x in refs:
            if x is None:
                continue
            q,t = x
            for key in ('all',f'q{q}'):
                times[key].update(n=1,**{k:int(v) for k,v in t.items()})
        for mode in a.MODES:
            values = [a.masks(sealed,v,mode,i) for v in a.VARIANTS]
            for x,m,o in zip(refs,*values,strict=True):
                if x is None:
                    check(o==0 and 1<=m<=63)
                    continue
                q,t = x
                for v,mask in zip(a.VARIANTS,(m,o),strict=True):
                    for key in ('all',f'q{q}'):
                        count(groups[f'{mode}/{v}/{key}'],mask,q)
                    count(runs[f'{mode}/{v}/{i}'],mask,q)
                target = 1<<q
                pairs[mode].update(n=1,changed=int(m!=o),
                                   gained=int(m!=target and o==target),
                                   lost=int(m==target and o!=target),
                                   new_exclusion=int(bool(m&target) and not o&target),
                                   rescued=int(not m&target and bool(o&target)))
    check(total==dict(n=27857,unknown=168))
    check(times['all']['n']==27689)
    for mode in a.MODES:
        m,o = (groups[f'{mode}/{v}/all'] for v in a.VARIANTS)
        delta = pairs[mode]
        check(m['n']==o['n']==delta['n']==27689)
        check(o['right']==m['right']+delta['gained']-delta['lost'])
        check(o['excluded']==m['excluded']+delta['new_exclusion']-delta['rescued'])
    for c in times.values():
        check(c['before_return']+c['at_return']+c['after_return']==c['n'])
        check(c['within']<=c['before_return'])
    return dict(pin=PIN, verified=verified, total=total, role=times, groups=groups,
                runs=runs, delta=pairs, validation_on_real_incidents=False, receiver_time=None)


if __name__=='__main__':
    save('score152r',score(Path(sys.argv[1])),sys.argv[2:])
