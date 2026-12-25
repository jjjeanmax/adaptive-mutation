"""Join the sealed outputs to unchanged scenario labels and recorded returns."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import handover144 as edges
import sequence144 as trial
from score143 import p, read, save, digest, check, HERE, ref, margins, clock_summary

PIN = 'd25e2957348d36c727e020da480d43e7990ee1ca329c02e4d76e076fb157ebea'
FIELDS = ('old','checked','pair','conditional')


def verify(row):
    check(len(row)==5 and all(type(v) is int and 0<v<64 for v in row[:4]))
    old,checked,pair,cond,used = row
    check(type(used) is bool)
    if used:
        check(checked.bit_count()>1 and cond in (8,16,32)
              and pair==cond|1 and cond & checked==cond)
    else:
        check(checked==pair==cond)


def paired(cell,phase,left,right):
    cell['n'] += 1
    cell['right'] += int(left==1 and right==1<<phase)
    cell['excluded'] += int(not left&1 or not right & (1<<phase))
    cell['ambiguous'] += int(left.bit_count()>1 or right.bit_count()>1)


def score(root):
    p.provenance(root)
    check(digest(HERE/'times144.json')==PIN and digest(HERE/'times143c.json')==trial.TRACE)
    prior = read('times143c')['batches']
    data = read(trial.NAME)
    check(data['seed']==trial.SEED and data['pins']==trial.pins() and data['earlier']==trial.TRACE)
    groups,pairs,byrun,transitions,delta = [defaultdict(Counter) for _ in range(5)]
    times = defaultdict(lambda:defaultdict(list))
    counts = Counter()
    baseline = read('handover144')['archive']
    for i,run in enumerate(p.m.source(root)):
        refs = ref.reference(run)
        changes = list(edges.segments(run,refs,Counter()))
        for mode in trial.MODES:
            previous = None
            for n in trial.SIZES:
                key = f'{n}/{mode}/{i}'
                same,preds,tape,updates = data['batches'].pop(key)
                old = p.unpack(prior[key+'/0'][1])
                answers,trace = p.unpack(preds),p.unpack(tape)
                prep = p.unpack(updates)
                check(all(len(x)==2 and min(x)>=0 for x in prep))
                tag = f'{n}/{mode}'
                for j,name in enumerate(('previous','sequence')):
                    times[tag]['update_'+name].extend(x[j] for x in prep)
                check(same==sum(a[0]==a[1]==o[0] for a,o in zip(answers,old,strict=True)))
                counts['n'] += len(answers)
                counts['parity'] += same
                counts['groups'] += len(prep)
                if previous is not None:
                    counts['repeat_equal'] += sum(x==y for x,y in zip(previous,answers,strict=True))
                previous = answers
                for a,x,row in zip(answers,refs,trace,strict=True):
                    verify(a)
                    q = x[3]
                    check(len(row)==5)
                    for key2,t in zip(('control','old_read','old_end','new_read','new_end'),row,strict=True):
                        times[tag][key2].append(t)
                    for k,name in enumerate(FIELDS):
                        ready,end = row[1:3] if k==0 else row[3:5]
                        for part in ('all',f'q{q}'):
                            margins(groups[f'{tag}/{name}/{part}'],q,a[k],row[0],ready,end)
                        margins(byrun[f'{tag}/{name}/{i}'],q,a[k],row[0],ready,end)
                    if a[4]:
                        for part in ('all',f'q{q}','tied' if x[5] else 'interior',x[2]):
                            cell = delta[f'{tag}/{part}']
                            cell['changed'] += 1
                            cell['true_in_previous'] += int(bool(a[1] & (1<<q)))
                            cell['correct'] += int(a[3]==1<<q)
                            cell['conditional_new_exclusion'] += int(a[3]!=1<<q and a[1] & (1<<q)!=0)
                            cell['pair_new_exclusion'] += int(not a[2] & (1<<q) and a[1] & (1<<q)!=0)
                            cell['matched_routine_excluded'] += int(not a[3] & 1)
                            cell['matched_routine_pair_excluded'] += int(not a[2] & 1)
                for k,name in enumerate(FIELDS):
                    masks = [a[k] for a in answers]
                    for phase,l,r in ref.matching(refs,False):
                        for part in ('all',f'q{phase}'):
                            paired(pairs[f'{tag}/{name}/{part}'],phase,masks[l],masks[r])
                    for edge in changes:
                        for part in ('all',f'q{edge.phase}'):
                            edges.observations(edge,refs,masks,transitions[f'{tag}/{name}/{part}'],
                                               defaultdict(list),{})
                for part in ('all',*(f'q{j}' for j in range(6))):
                    base = transitions[f'{tag}/old/{part}']
                    if i==11:
                        check(dict(base)==baseline[f'{mode}/{part}'])
    check(not data['batches'] and counts['n']==48704)
    for row in groups.values():
        row['pass'] = row['timely']*5>=row['n']*4 and row['excluded']*20<=row['n']
    return dict(trace=PIN,counts=counts,groups=groups,byrun=byrun,pairs=pairs,changes=delta,
                transitions=transitions,
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in times.items()})


if __name__=='__main__':
    save('scored144',score(Path(sys.argv[1])),sys.argv[2:])
