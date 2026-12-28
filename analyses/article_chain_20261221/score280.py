"""Recover actual dependencies from value probes, then compare pre-read forecasts."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from pathlib import Path
from random import Random
from statistics import median
import sys
import zlib

import capture280 as a
from capture278 import HERE, check, digest, book

LOCK = '57125e4400180f32284dec058f4486caecd629781faff71a8176c31f8520d2c5'
OUT = HERE/'score280.json'


def inspect_trial(name, trial, rng):
    counts = defaultdict(Counter)
    paired = defaultdict(Counter)
    faults = defaultdict(Counter)
    times = defaultdict(list)
    mapping = trial['mapping']
    check((mapping is None) == (name == 'deferred'))
    for row, prior in zip(trial['records'], a.inputs(), strict=True):
        idx,j,_,_,page,x,t,expected,base,enriched,grouped = prior
        check(x in (t,t-1) and expected == (1 if x<t else 2))
        check(row[:2] == [idx,j] and enriched == base|1 and grouped == 1)
        key = 'reached' if x==t else 'short'
        order = [True,False]
        rng.shuffle(order)
        check([v[0] for v in row[2]] == order)
        successes = Counter()
        for full,edges,obs,gated,changes,before,after,clock,y,z in row[2]:
            # Both outputs are recorded by an integer receiver, not inferred
            # from an edge, observation, nominal instruction or real role.
            check(type(full) is bool and type(y) is type(z) is int and z-y in (0,1))
            effect = z-y
            check(y == x + effect*sum(page))
            check(effect == int(name=='neutral' or full or x<t))
            truth = 1 if effect else 2
            start,arrive,issued,accepted,registered,done,end = clock
            check(0 <= start and clock == sorted(clock) and
                  all(len(c)==3 and c==sorted(c) and min(c)>=0 for c in (before,after)))
            use, mismatch, phases = obs
            check(use in (0,1,2) and phases == base | int(use==expected==1))
            check(mismatch is bool(use and use != expected))
            check(gated == (enriched if mismatch or not use else grouped))
            if mapping is None:
                check(not edges and not changes and use == 0)
            else:
                (offset,dest,seen), = edges
                check(start <= seen <= arrive and offset == mapping[0])
                check(dest in dict(mapping[1]))
                if seen == arrive or arrive>250_000_000:
                    check(use == 0)
                else:
                    check(use == 2-dict(mapping[1])[dest])
                for kind, r in zip(a.FAULTS,changes,strict=True):
                    predicted = r[0]
                    if kind != 'other_valid_edge':
                        check(r == [0,False,base])
                    faults[kind].update(n=1, correct=predicted==truth, unknown=not predicted,
                                        errors=bool(predicted and predicted!=truth))
            ok = use==truth
            in_call = issued < accepted and registered < min(done,end,250_000_000)
            total_limit = min(before[1],after[1],before[2],after[2],done,end,250_000_000)
            read_limit = min(before[1]-before[0],after[1]-after[0],
                             done-arrive,end-arrive,250_000_000)
            total = in_call and registered < total_limit
            common = in_call and registered-arrive < read_limit
            metrics = dict(correct=ok, document=expected==truth,
                           local=ok and in_call, total=ok and total, read=ok and common,
                           strict=ok and common and total)
            successes.update(metrics)
            for tag in ('all',key,('used' if effect else 'unused'),
                        key+('/full' if full else '/threshold')):
                counts[tag].update(metrics)
                counts[tag].update(n=1, error=bool(use and not ok), unknown=not use,
                    unobserved_answer=0, conflict=mismatch, changed=gated!=grouped,
                    conflict_veto=mismatch and gated!=grouped,
                    ambiguity=gated.bit_count()>1, tie=issued==accepted,
                    issued_early=issued < total_limit,
                    issued_early_read=issued-arrive < read_limit,
                    longer=done>max(before[1],after[1]))
            for k,val in {'preparation':arrive,'issued':issued,'registered':registered,
                          'read_to_register':registered-arrive,'end':end,'read_end':done,
                          'control_before':before[1], 'control_after':after[1],
                          'total_budget':total_limit,'read_budget':read_limit}.items():
                times[k].append(val)
        for tag in (key,'all'):
            paired[tag].update(n=1)
            paired[tag].update({k:int(n==2) for k,n in successes.items()})
    check(all(paired[k]['n']==450 for k in ('short','reached')) and counts['all']['n']==1800)
    def passed(which):
        return (all(5*r[which] >= 4*r['n'] for r in paired.values())
                and all(5*r[which]>=4*r['n'] and 20*r['error']<=r['n']
                        for k,r in counts.items() if k in ('used','unused')))
    return dict(observations=counts, pairs=paired, faults=faults,
                median_ns={k:median(v) for k,v in times.items()},
                before_timing=passed('correct'), meets_both_clocks=passed('strict'))


def score():
    check(digest(a.OUT)==LOCK)
    raw = json.loads(zlib.decompress(b64decode(a.OUT.read_bytes().strip(), validate=True)))
    check(raw['pins']==a.pins() and tuple(raw['faults'])==a.FAULTS and raw['seed']==a.SEED)
    check(raw['corporate'] is raw['phase_accuracy'] is None)
    rng = Random(a.SEED)
    names = ('primary','reverse','deferred','neutral')
    check(set(raw['trials'])==set(names))
    return dict(seal=LOCK,scorer=digest(Path(__file__)),python=raw['interpreter'],
                trials={n:inspect_trial(n,raw['trials'][n],rng) for n in names},
                corporate=None,phase_accuracy=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw = book.pack(score())
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes().replace(b'\r\n',b'\n') == raw)
    print(digest(OUT))
