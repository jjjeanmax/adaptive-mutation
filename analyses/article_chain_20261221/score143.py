"""Join the two sealed timing tapes. Reference labels stay unchanged."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import inline143 as inline
import order143 as order
import switch143 as trial
import score138 as ref
from receipt142 import margins,clock_summary
from switch143 import p, read, save, digest, check, HERE

SECOND = 'f9066c66c03671d4ed8e38ff3b7af7caf0cff478c27815ca265d4550690faaa6'


def add_pairs(cells,tag,refs,masks,k):
    for phase,l,r in ref.matching(refs,False):
        a,b = masks[l][k],masks[r][k]
        for part in ('all',f'q{phase}'):
            c = cells[f'{tag}/{part}']
            c['n'] += 1
            c['right'] += int(a==1 and b==1<<phase)
            c['excluded'] += int(not a&1 or not b&(1<<phase))
            c['ambiguous'] += int(max(a.bit_count(),b.bit_count())>1)


def score(root):
    p.provenance(root)
    check(digest(HERE/'times143.json')==inline.TRACE and digest(HERE/'times143b.json')==SECOND)
    a,b = read(trial.NAME),read(inline.NAME)
    check(a['pins']==trial.pins() and a['seed']==trial.SEED)
    check(b['pins']==inline.pins() and b['seed']==inline.SEED)
    frozen = read('cost141_trace')['batches']
    gold = read('stream141')['marks']
    cells,changes,pairs,byrun = (defaultdict(Counter) for _ in range(4))
    costs = defaultdict(lambda:defaultdict(list))
    counts = Counter()
    for i,run in enumerate(p.m.source(root)):
        refs = ref.reference(run)
        zones = order.boundaries(run,refs,Counter(),defaultdict(Counter))
        for mode in trial.MODES:
            for n in trial.SIZES:
                key = f'{n}/{mode}/{i}'
                old = p.unpack(frozen.pop(key))[0]
                check(p.sha256(p.pack(old)).hexdigest()==gold[f'{mode}/{i}'])
                recorded,answers,tape = a['batches'].pop(key)
                first = p.unpack(answers)
                check(recorded==sum(u==v==row[0] for (u,v,w),row in zip(first,old,strict=True)))
                counts['original'] += len(first)
                counts['equal'] += recorded
                groups = [(f'{n}/{mode}',trial.WAYS,first,p.unpack(tape))]
                for rep in range(3 if n==1 and mode=='clean' else 1):
                    same,mask,times = b['batches'].pop(key+'/'+str(rep))
                    both = p.unpack(mask)
                    check(same==sum(u==v==row[2] for (u,v),row in zip(both,first,strict=True)))
                    counts['repeat'] += len(both)
                    counts['same'] += same
                    groups.append((f'{n}/{mode}/r{rep}',('wrapped','inline'),both,p.unpack(times)))
                for name,ways,masks,trace in groups:
                    for k,way in enumerate(ways):
                        tag = name+'/'+way
                        if n==1 and way in ('fused','switch'):
                            add_pairs(pairs,tag,refs,masks,k)
                        for x,zone,ans,row in zip(refs,zones,masks,trace,strict=True):
                            check(len(row)==2*len(ways)+1)
                            control = row[0]
                            ready,end = row[k*2+1:k*2+3]
                            mask,q = ans[k],x[3]
                            for stat,value in (('control',control),('received',ready),
                                               ('total',end),('delta',end-control)):
                                costs[tag][stat].append(value)
                            for group in ('all',f'q{q}'):
                                margins(cells[tag+'/'+group],q,mask,control,ready,end)
                            margins(byrun[tag+'/'+str(i)],q,mask,control,ready,end)
                            if way=='switch' and n==1:
                                base = ans[1]
                                check(mask&base==base)
                                for split in ('primary',zone):
                                    c = changes[f'{mode}/{split}/q{q}']
                                    c['n'] += 1
                                    c['changed'] += int(mask!=base)
                                    c['saved'] += int(not (base & (1<<q)) and bool(mask & (1<<q)))
                                    c['lost'] += int(base==1<<q and mask!=base)
                                    c['remaining'] += int(not mask & (1<<q))
    check(not any((a['batches'],b['batches'],frozen)))
    for row in cells.values():
        row['both'] = row['timely']*5>=row['n']*4 and row['excluded']*20<=row['n']
    return dict(first=inline.TRACE,second=SECOND,counts=counts,groups=cells,
                changes=changes,pairs=pairs,byrun=byrun,
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in costs.items()})


if __name__=='__main__':
    save('score143',score(Path(sys.argv[1])),sys.argv[2:])
