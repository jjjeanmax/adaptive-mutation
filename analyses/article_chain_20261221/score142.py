"""Join the sealed measurements to the original reference without moving any boundary."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import speed142 as bench
from speed142 import p, read, save, digest, HERE, check, WAYS, MODES, SIZES, f, v
from cost141 import t, clock_summary

TRACE = '19879451869eebc07023242b233dd6b2fd43287b7b2c674be095ce1a6c448d6d'
PREVIOUS = '6b614636989c39cffa33bd312f41f8d8958975268aef0e5f9364e066d2cfde59'


def queues(schedule,jobs,scale):
    """Integer ns. Require strict spare time between consecutive groups."""
    result = Counter()
    end = None
    for tick,duration in zip(schedule,jobs,strict=True):
        check(type(duration) is int and duration>0)
        if end is not None:
            result['intervals'] += 1
            result['no_margin'] += int(end>=tick)
            result['lag_max_scaled'] = max(result['lag_max_scaled'],end-tick)
        end = max(tick,end or 0)+duration*scale
    return result


def durations(blocks,trace,updates):
    pos = 0
    schedule = []
    jobs = [[] for _ in WAYS]
    for (tick,calls),times in zip(blocks,updates,strict=True):
        check(len(times)==3 and all(type(x) is int and x>0 for x in times))
        schedule.append(tick)
        for k,d in enumerate(times):
            jobs[k].append(d+sum(row[2+2*k] for row in trace[pos:pos+len(calls)]))
        pos += len(calls)
    check(pos==len(trace))
    return schedule,jobs


def score(root):
    p.provenance(root)
    check(digest(HERE/'times142.json')==TRACE and digest(HERE/'cost141_trace.json')==PREVIOUS)
    data = read(bench.NAME)
    check(data['seed']==bench.SEED and data['pins']==bench.pins())
    gold = read('stream141')['marks']
    frozen = read('cost141_trace')['batches']
    groups = defaultdict(Counter)
    costs = defaultdict(lambda:defaultdict(list))
    backlog = defaultdict(Counter)
    compare = defaultdict(Counter)
    for i,run in enumerate(p.m.source(root)):
        refs = v.s.ref.reference(run)
        blocks = list(f.groups(p.m.incoming(run)))
        for mode in MODES:
            for n in SIZES:
                name = f'{n}/{mode}'
                key = name+'/'+str(i)
                mark,encoded = data['batches'].pop(key)
                cold,trace,updates = p.unpack(encoded)
                answers = p.unpack(frozen.pop(key))[0]
                check(p.sha256(p.pack(answers)).hexdigest()==mark==gold[f'{mode}/{i}'])
                check(len(cold)==3 and all(type(x) is int and x>0 for x in cold))
                schedule,jobs = durations(blocks,trace,updates)
                for k,way in enumerate(WAYS):
                    tag = name+'/'+way
                    cost = costs[tag]
                    cost['cold'].append(cold[k])
                    cost['finish'].extend(row[k] for row in updates)
                    for scale in (1,10,100):
                        s = queues(schedule,jobs[k],scale)
                        c = backlog[tag+'/'+str(scale)]
                        for field in ('intervals','no_margin'):
                            c[field] += s[field]
                        c['lag_max_scaled'] = max(c['lag_max_scaled'],s['lag_max_scaled'])
                    for ref,ans,row in zip(refs,answers,trace,strict=True):
                        check(len(row)==7)
                        q = ref[3]
                        control = row[0]
                        ready,end = row[1+2*k:3+2*k]
                        for item,value in (('control',control),('ready',ready),('total',end),
                                           ('delta',end-control)):
                            cost[item].append(value)
                        for field,mask in zip(('cautious','lab'),ans[:2]):
                            for sub in ('all',f'q{q}'):
                                t.tally(groups[f'{tag}/{field}/{sub}'],q,control,ready,end,mask)
                            if mask==1<<q:
                                bits = ''.join(str(int(row[j]<min(control,row[j+1],t.LIMIT)))
                                               for j in (1,3,5))
                                if k==0:
                                    compare[f'{name}/{field}'][bits] += 1
    check(not data['batches'] and not frozen)
    for c in groups.values():
        c['both'] = c['timely']*5>=4*c['n'] and c['excluded']*20<=c['n']
    return dict(trace=TRACE,prior=PREVIOUS,groups=groups,paired=compare,queue=backlog,
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in costs.items()})


if __name__=='__main__':
    save('score142',score(Path(sys.argv[1])),sys.argv[2:])
