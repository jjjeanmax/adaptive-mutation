"""Receipt versus readiness under fixed deadlines. Archive clock audit."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import receive142 as trial
import score142 as previous
from score142 import p, read, save, digest, check, HERE, v, t, clock_summary

TRACE = '1897aa0111de03c9ac412f7ee56420b7b48bdfd9b5070a54da8b81b02854febc'
EXTRA_NS = (0,100,200,500,1000,5000)


def margins(stats,phase,mask,control,ready,end):
    t.tally(stats,phase,control,ready,end,mask)
    room = min(control,end,t.LIMIT)-ready
    stats['available'] += int(room>0)
    stats['small'] += int(0<room<=200)
    stats['equal'] += int(room==0)
    for extra in EXTRA_NS:
        stats['strict_'+str(extra)] += int(mask==1<<phase and room>extra)


def score(root):
    p.provenance(root)
    check(digest(HERE/'handoff142.json')==TRACE and
          digest(HERE/'times142.json')==previous.TRACE and
          digest(HERE/'cost141_trace.json')==previous.PREVIOUS)
    data = read(trial.NAME)
    check(data['seed']==trial.SEED and data['pins']==trial.pins())
    prior = read('times142')['batches']
    frozen = read('cost141_trace')['batches']
    groups = defaultdict(Counter)
    costs = defaultdict(lambda:defaultdict(list))
    counts = Counter()
    gaps = Counter()
    for i,run in enumerate(p.m.source(root)):
        refs = v.s.ref.reference(run)
        times = {round(e['received_s']*1e9) for e in run['events']}
        times.update(round(e['time_s']*1e9) for e in run['clients']+run['truth'])
        ordered = sorted(times)
        gaps.update(b-a for a,b in zip(ordered,ordered[1:]))
        for at,due,_,_,_,_,_,_,_,returned in refs:
            counts['n'] += 1
            counts['same_return'] += int(at==returned)
            counts['positive_margin'] += int(at<due)
        for mode in trial.MODES:
            for n in trial.SIZES:
                name = f'{n}/{mode}'
                key = name+'/'+str(i)
                mark,n_equal,encoded = data['batches'].pop(key)
                masks,trace = p.unpack(encoded)
                check(p.sha256(p.pack(masks)).hexdigest()==mark)
                older,blob = prior.pop(key)
                original = p.unpack(frozen.pop(key))[0]
                check(p.sha256(p.pack(original)).hexdigest()==older)
                check(n_equal==sum(m==o[0] for m,o in zip(masks,original,strict=True)))
                counts['same_mask'] += n_equal
                counts['received'] += len(masks)
                for x,mask,answer,row,old in zip(refs,masks,original,trace,p.unpack(blob)[1],strict=True):
                    first,control,ready,end = row
                    check(first in (0,1))
                    for route,result,c,r,e in (('entry',answer[0],old[0],old[5],old[6]),
                                               ('receipt',mask,control,ready,end)):
                        tag = name+'/'+route
                        for field,value in (('control',c),('ready',r),('total',e),('delta',e-c)):
                            costs[tag][field].append(value)
                        for part in ('all','q'+str(x[3])):
                            margins(groups[tag+'/'+part],x[3],result,c,r,e)
    check(not any((prior,frozen,data['batches'])))
    for row in groups.values():
        check(row['timely']==row['strict_0'])
        row['both'] = row['timely']*5>=row['n']*4 and row['excluded']*20<=row['n']
    return dict(trace=TRACE,prior=previous.TRACE,counts=counts,gap_ns=sorted(gaps.items()),
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in costs.items()},
                groups=groups)


if __name__=='__main__':
    save('receipt142',score(Path(sys.argv[1])),sys.argv[2:])
