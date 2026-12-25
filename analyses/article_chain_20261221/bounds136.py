"""Retrospective bounds on stream state before an unlogged HTTP handler entry.

The two clocks, prior client and truth labels are used by the verifier alone.
The passive stream snapshots were committed before this comparison.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys

from prepare135 import check, partition, save
from score135 import UNIT, clock, truth, matches, ref

TTL = 250_000_000
UNKNOWN = 6


def window(previous, event, duration):
    occurred = clock(event['occurred_s'])
    received = clock(event['received_s'])
    d = Decimal(str(event['latency_ms'])) * 10**18
    check(d.is_finite() and d >= 0 and 0 <= previous <= occurred <= received)
    # Round elapsed time down, widening the entry interval, never narrowing it.
    hi = occurred - int(d) if duration else occurred
    check(previous <= hi)
    return previous, hi


class Cache:
    """Right-continuous timeline of the last available ordinary_only answer."""
    def __init__(self, frames):
        self.times = [0]
        self.items = [(UNKNOWN,None)]
        expiry = old = -1
        for snap in frames:
            check(old < snap.cut < snap.ready and snap.ordinary in range(7))
            old = snap.cut
            # 135B requires ready < floor(query in ns), age from cut < 250 ms.
            at = (snap.ready + 1)*UNIT
            check(at > self.times[-1])
            if self.times[-1] < expiry < at:
                self.times.append(expiry)
                self.items.append((UNKNOWN,None))
            expiry = (snap.cut + TTL)*UNIT
            self.times.append(at)
            self.items.append((snap.ordinary if at < expiry else UNKNOWN,at))
        if self.times[-1] < expiry:
            self.times.append(expiry)
            self.items.append((UNKNOWN,None))

    def observe(self, lo, hi):
        check(0 <= lo <= hi)
        first = bisect_right(self.times,lo)-1
        last = bisect_right(self.times,hi)-1
        code, at = self.items[last]
        values = {v for v,_ in self.items[first:last+1]}
        if code==UNKNOWN:
            readiness = 'no_point_at_upper'
        else:
            readiness = 'ready_by_lower' if at <= lo else 'ready_inside'
        return values,readiness,code


def classify(stamps, phases, interval, cache):
    lo,hi = interval
    a = bisect_right(stamps,lo)-1
    b = bisect_right(stamps,hi)-1
    values,readiness,code = cache.observe(lo,hi)
    result = Counter(n=1)
    result[readiness] += 1
    result['has_point_everywhere'] += int(UNKNOWN not in values)
    result['only_unknown'] += int(values=={UNKNOWN})
    result['constant_point'] += int(len(values)==1 and UNKNOWN not in values)
    result['variable_answer'] += int(len(values)>1)
    result['new_snapshot_same_point'] += int(readiness=='ready_inside' and values=={code})
    if a<0:
        result['unlabelled_left'] += 1
    elif a!=b:
        result['reference_changes'] += 1
    else:
        phase = phases[a]
        result['reference_stable'] += 1
        if values=={phase}:
            result['stable_correct'] += 1
        elif values=={UNKNOWN}:
            result['stable_unknown'] += 1
        elif phase not in values and UNKNOWN not in values:
            result['always_wrong'] += 1
        else:
            result['timing_dependent'] += 1
        result['constant_wrong'] += int(len(values)==1 and code not in (phase,UNKNOWN))
        result['correct_at_upper'] += int(code==phase)
    return result


def score_run(record,frames,mode,scores,by_phase,pairs):
    cache = Cache(frames)
    labels,_,intervals = truth(record)
    returns = [sorted(clock(c['time_s']) for c in record['clients'] if c['actor']==who)
               for who in ref.ACTORS]
    stamps = [clock(x['time_s']) for x in record['truth']]
    phases = [x['state'] for x in record['truth']]
    per_event = {}
    for i,(actor,q) in labels.items():
        if actor is None:
            continue
        event = record['events'][i]
        t = clock(event['received_s'])
        r = returns[actor]
        k = bisect_right(r,t)
        check(k<len(r) and r[k]>t)
        lo = r[k-1] if k else 0
        for variant in ('order','duration'):
            key = mode+'/'+variant
            interval = window(lo,event,variant=='duration')
            result = classify(stamps,phases,interval,cache)
            scores[key].update(result)
            if result['reference_stable']:
                phase = phases[bisect_right(stamps,lo)-1]
                by_phase[key+'/'+str(phase)].update(result)
            # Original pairs are defined by phase at HTTP receipt. Require no
            # transition from the left endpoint through that receipt too.
            same = bisect_right(stamps,lo)-1==intervals[i]
            per_event[variant,i] = (same, bool(result['constant_point']),
                                    same and bool(result['stable_correct']))
    for kind,group in matches(record,labels,intervals).items():
        for variant in ('order','duration'):
            stats = pairs[mode+'/'+variant+'/'+kind]
            for i,j in group:
                stats['n'] += 1
                for field,x,y in zip(('same_reference','constant_point','both_correct'),
                                     per_event[variant,i],per_event[variant,j],strict=True):
                    stats[field] += int(x and y)


def compute(root):
    from measure135b import sources, STREAM
    rows = partition(root,'r06')
    scores,by_phase,pairs = (defaultdict(Counter) for _ in range(3))
    tapes = {}
    for mode in STREAM:
        tapes[mode],frames = sources(root,mode)
        for record,snaps in zip(rows,frames,strict=True):
            score_run(record,snaps,mode,scores,by_phase,pairs)
        print(mode,dict(scores[mode+'/duration']),flush=True)
    check(len(rows)==216 and len(scores)==4 and len(pairs)==16)
    for table in scores.values():
        check(table['n']==168686 and table['reference_stable']==sum(
            table[k] for k in ('stable_correct','stable_unknown','always_wrong','timing_dependent')))
    return dict(archive=ref.ARCHIVES['r06'][1],tapes=tapes,runs=len(rows),
                scores=scores,by_phase=by_phase,pairs=pairs)


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    save('bounds136_result',compute(Path(folder)),flags)
