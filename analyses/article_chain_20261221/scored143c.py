"""Join timing and masks with the primary reference, including every tied request."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import checked143 as trial
from score143 import p, read, save, digest, check, HERE, ref, margins, clock_summary

TRACE = 'b8cad04ef3b1725ff306e7036bd97f27e794856c61a2a73262f7d41e9130217d'


def score(root):
    p.provenance(root)
    check(digest(HERE/'times143c.json')==TRACE and digest(HERE/'times143.json')==trial.TRACE)
    data = read(trial.NAME)
    check(data['seed']==trial.SEED and data['pins']==trial.pins())
    earlier = read('times143')['batches']
    groups = defaultdict(Counter)
    costs = defaultdict(lambda:defaultdict(list))
    counts = Counter()
    for i,run in enumerate(p.m.source(root)):
        refs = ref.reference(run)
        for mode in trial.MODES:
            for n in trial.SIZES:
                key = f'{n}/{mode}/{i}'
                old = p.unpack(earlier.pop(key)[1])
                for rep in range(3 if n==1 and mode=='clean' else 1):
                    same,mask,times = data['batches'].pop(key+'/'+str(rep))
                    both,trace = p.unpack(mask),p.unpack(times)
                    check(same==sum(u==v==row[2] for (u,v),row in zip(both,old,strict=True)))
                    counts['n'] += len(both)
                    counts['equal'] += same
                    for k,way in enumerate(('checked','inline')):
                        tag = f'{n}/{mode}/{rep}/{way}'
                        for x,ans,row in zip(refs,both,trace,strict=True):
                            check(len(row)==5 and len(ans)==2)
                            control = row[0]
                            ready,end = row[k*2+1:k*2+3]
                            for stat,value in (('control',control),('received',ready),
                                               ('total',end),('delta',end-control)):
                                costs[tag][stat].append(value)
                            for group in ('all',f'q{x[3]}',f'run{i}'):
                                margins(groups[tag+'/'+group],x[3],ans[k],control,ready,end)
    check(not earlier and not data['batches'])
    for row in groups.values():
        row['both'] = row['timely']*5>=row['n']*4 and row['excluded']*20<=row['n']
    return dict(trace=TRACE,counts=counts,groups=groups,
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in costs.items()})


if __name__=='__main__':
    save('scored143c',score(Path(sys.argv[1])),sys.argv[2:])
