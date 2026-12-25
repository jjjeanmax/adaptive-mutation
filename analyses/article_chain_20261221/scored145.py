"""Join the archived reference only after local execution records have been sealed."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys
import engine145 as trial
from score143 import p, ref, digest, read, save, check, HERE, clock_summary
from phase_request_history import LIMIT

PIN = '003625bf33831099771776ee99e7a4cad20aaebd12fd7a68fda717b6fb440a37'
WAYS = ('inside','prepared')
PROBES = ('early','foreign','live','duplicate','closed','lost_close')


def valid_times(seq):
    check(all(type(t) is int and t>=0 for t in seq))
    check(list(seq)==sorted(seq))


def decisions(k,times,raw,watched):
    order,start,issued,accepted,done,end = times
    check(order==([1,2,3,4] if k==0 else [2,1,3,4]))
    valid_times((start,issued,accepted,done,end) if k==0 else
                (issued,start,accepted,done,end))
    active = start<accepted<min(done,LIMIT)
    return active,active and accepted<watched,active and accepted<raw


def tally(c,q,m,flags):
    correct = m==1<<q
    c['n'] += 1
    c['right'] += int(correct)
    c['excluded'] += int(not m & (1<<q))
    c['ambiguous'] += int(m.bit_count()>1)
    c['wrong_single'] += int(not correct and m.bit_count()==1)
    for name,value in zip(('active','watched','strict'),flags,strict=True):
        c[name+'_eligible'] += int(value)
        c[name] += int(value and correct)


def probe(c,values):
    for name,m in zip(PROBES,values,strict=True):
        check(type(m) is int and m in (8,63))
        c[name] += int(m==8)
    c['n'] += 1


def score(root):
    p.provenance(root)
    check(digest(HERE/'times145.json')==PIN and digest(HERE/'times144.json')==trial.TRACE)
    data = read(trial.NAME)
    prior = read('times144')['batches']
    check(data['pins']==trial.pins() and data['seed']==trial.SEED and data['earlier']==trial.TRACE)
    groups,runs,pairs,tests,counts = (defaultdict(Counter) for _ in range(5))
    times = defaultdict(lambda:defaultdict(list))
    rng = Random(trial.SEED)
    for i,run in enumerate(p.m.source(root)):
        refs = ref.reference(run)
        for mode in trial.MODES:
            for n in trial.SIZES:
                tag = f'{n}/{mode}'
                key = f'{tag}/{i}'
                answers,elapsed,updates = map(p.unpack,data['batches'].pop(key))
                expected = p.unpack(prior[key][1])
                check(len(updates)==len({x[0] for x in refs}))
                for u,v in updates:
                    valid_times([u])
                    valid_times([v])
                    times[tag]['update_inside'].append(u)
                    times[tag]['update_prepared'].append(v)
                flags = []
                for a,t,old,x in zip(answers,elapsed,expected,refs,strict=True):
                    probe(tests[tag],a[2])
                    order,raw,(events,start,end,control),inside,prepared = t
                    planned = [0,1,2,3]
                    rng.shuffle(planned)
                    check(order==planned and events==[1,4])
                    valid_times((start,end,control))
                    valid_times([raw])
                    ts = times[tag]
                    ts['raw'].append(raw)
                    ts['watched'].append(control)
                    ts['watched_vm'].append(end-start)
                    c = counts[tag]
                    c['n'] += 1
                    c['agree'] += int(a[0][1]==a[1][1]==old[1])
                    strict = []
                    for k,name in enumerate(WAYS):
                        before,m = a[k]
                        check(type(before) is type(m) is int and 0<before<64 and m in (before,63))
                        c[name+'_changed'] += int(before!=m)
                        rec = t[k+3]
                        eligible = decisions(k,rec,raw,control)
                        strict.append(eligible[2])
                        ts[name+'_accepted'].append(rec[3])
                        ts[name+'_vm'].append(rec[4]-rec[1])
                        ts[name+'_total'].append(rec[5])
                        q = x[3]
                        for part in ('all',f'q{q}'):
                            tally(groups[f'{tag}/{name}/{part}'],q,m,eligible)
                        tally(runs[f'{tag}/{name}/{i}'],q,m,eligible)
                    flags.append(strict)
                for q,l,r in ref.matching(refs,False):
                    for k,name in enumerate(WAYS):
                        left,right = answers[l][k][1],answers[r][k][1]
                        for part in ('all',f'q{q}'):
                            c = pairs[f'{tag}/{name}/{part}']
                            c['n'] += 1
                            ok = left==1 and right==(1<<q)
                            c['right'] += int(ok)
                            c['strict'] += int(ok and flags[l][k] and flags[r][k])
                            c['excluded'] += int(not left&1 or not right&(1<<q))
    check(not data['batches'] and sum(x['n'] for x in counts.values())==48704)
    for cell in groups.values():
        cell['pass'] = cell['strict']*5>=cell['n']*4 and cell['excluded']*20<=cell['n']
    return dict(trace=PIN,apsw=data['apsw'],sqlite=data['sqlite'],counts=counts,tests=tests,
                groups=groups,runs=runs,pairs=pairs,
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in times.items()})


if __name__=='__main__':
    save('scored145',score(Path(sys.argv[1])),sys.argv[2:])
