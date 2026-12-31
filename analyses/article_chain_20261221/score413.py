"""Only after a seal. Same independent-of-predictor joins and clocks as 407."""
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import json

import bounds407 as limits
from capture413 import HERE, ARMS, MODES, c, require
from score407 import CUTS

METRICS = ('n','phase','strict','excluded','wrong','unique','gain','lost',
           'new_wrong','added','new_wrong_no0','added_no0')


@lru_cache(maxsize=16384)
def stats(key, twin=None):
    lane, q, predictions = key
    raw = []
    for i, pair in enumerate(predictions):
        x, y = pair[lane], pair[1-lane]
        a, b = (1, 0) if twin is None else twin[2][i]
        require(0 < (x|y) < 64 and 0 < (a|b) < 64)
        hit = (x|y) == q and (a|b) == 1
        raw.append((hit, hit and not (y or b), not ((x|y)&q and (a|b)&1),
                    not (x and a), not (x and y) and not (a and b)))
    return tuple((1,hit,ok,ex,bad,unique,ok and not raw[0][1],not ok and raw[0][1],
                  bad and not raw[0][3],ex and not raw[0][2],bad and not raw[1][3],
                  ex and not raw[1][2]) for hit,ok,ex,bad,unique in raw)


def calibration():
    return {k: [[0,0.,0,0.] for _ in range(10)] for k in ('profile','both')}


def record(bins, lane, probs):
    for k, p in zip(('profile','both'), probs, strict=True):
        require(0<=p<=1)
        cell = bins[k][bisect_right(CUTS,p)]
        cell[0] += 1
        cell[1] += p
        cell[2] += lane==0
        cell[3] += (p-(lane==0))**2


def score(rows, summary, ARMS=ARMS, candidate='both'):
    groups = defaultdict(lambda: defaultdict(lambda: defaultdict(lambda: defaultdict(Counter))))
    bins = defaultdict(lambda: defaultdict(lambda: defaultdict(calibration)))
    buckets = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    bounds = defaultdict(Counter)
    truth_counts = Counter()
    for name,row,rec,out in rows:
        # Pass 406 and candidate through the *unchanged* 407 bounding program.
        # Fill indices explicitly since 407B also has two single-op controls.
        def aligned(pair):
            result = [None]*len(limits.ARMS)
            for x,(a,b) in zip(pair,limits.INDICES,strict=True):
                result[a],result[b] = x[0][0],x[0][ARMS.index(candidate)]
            return tuple(result)
        interval = limits.bounds(row, {i:(aligned(pair),) for i,pair in out.items()})
        bounds[name].update(interval)
        bounds['total'].update(interval)
        events = c.ref.direct(row)
        links = c.ref.compatibility(events,row['clients'])
        calls = c.calls(row)
        truth, end = row['truth'], row['observation_end_s']
        times = [r['time_s'] for r in truth]
        returns = [[e['time_s'] for e in row['clients'] if e['actor']==role]
                   for role in c.ref.ACTORS]
        require(set(calls)==set(out))
        for mode, col in zip(MODES, range(2), strict=True):
            group = groups[name][mode]
            positions = buckets[name][mode]
            pairs = defaultdict(lambda: ([],[]))
            lost, first = set(), {}
            rank, prior = [-1,-1], [None,None]
            count = 0
            for i, pair in out.items():
                values, probs, support = pair[col]
                event = events[i]
                t = event['received_s']
                z = bisect_right(times,t)-1
                require(z>=0)
                who, when = links[i]
                bound = who in c.ref.ACTORS
                if not col:
                    truth_counts['operations'] += 1
                    truth_counts['single_support'] += int(not all(support))
                    truth_counts['unbound_support'] += int(not bound and not all(support))
                if not bound:
                    lost.add(z)
                    for arm, (a,b) in zip(ARMS,values,strict=True):
                        group['unbound'][arm].update(n=1, unique=int(not(a and b)),
                                                      singleton=int((a|b).bit_count()==1))
                    continue
                lane = c.ref.ACTORS.index(who)
                q = truth[z]['state'] if lane else 0
                r = rec['rows'][count]
                count += 1
                require([event['target'],event['method'],event['path'],event['status'],
                         who,q,t]==r[:2]+r[3:] and when>=t and support[lane])
                n = bisect_right(returns[lane],t)
                require(n>rank[lane])
                key = lane,1<<q,values
                if lane and z not in first:
                    first[z] = t,z in lost,key
                tags = ['all','q'+str(q)]
                if not lane:
                    tags.append('routine')
                elif q==0:
                    tags.append('other_q0')
                if prior[lane] is not None and prior[lane]!=q:
                    tags.extend(('transition','to_q'+str(q)))
                if n>rank[lane]+1:
                    tags.append('after_gap')
                for tag in tags:
                    positions[tag][key,None] += 1
                rank[lane],prior[lane] = n,q
                record(bins[name][mode]['all'],lane,probs)
                pairs[r[0],r[1],r[3]][lane].append((key, probs))
            require(count==len(rec['rows']) and len(out)-count==rec['miss'])
            for left,right in pairs.values():
                for (twin,p),(key,rp) in zip(left,right):
                    if key[1]!=1:
                        for tag in ('diff','diff_q'+str(key[1].bit_length()-1)):
                            positions[tag][key,twin] += 1
                        record(bins[name][mode]['diff'],0,p)
                        record(bins[name][mode]['diff'],1,rp)
            for j, at in enumerate(times):
                if not j or at>=end:
                    continue
                edge = min(end,at+.25,times[j+1] if j+1<len(times) else end)
                t, earlier, key = first.get(j,(end,False,None))
                ok = t<edge
                batch = stats(key) if ok else ((0,)*len(METRICS),)*len(ARMS)
                for arm, v in zip(ARMS,batch,strict=True):
                    m = dict(zip(METRICS,map(int,v),strict=True))
                    m.update(n=1, observed=int(j in first), window=int(ok),
                             earlier=int(ok and earlier),clean=int(m['strict'] and not earlier))
                    for tag in ('actual','actual_q'+str(truth[j]['state'])):
                        group[tag][arm].update(m)
    for name, modes in buckets.items():
        for mode, entries in modes.items():
            dest = groups[name][mode]
            for tag,counts in entries.items():
                for (key,twin),n in counts.items():
                    for arm,values in zip(ARMS,stats(key,twin),strict=True):
                        dest[tag][arm].update({k:n*v for k,v in zip(METRICS,values,strict=True)})
            for tag, data in dest.items():
                for arm, item in data.items():
                    groups['total'][mode][tag][arm].update(item)
            for tag, info in bins[name][mode].items():
                for model,cells in info.items():
                    out = bins['total'][mode][tag][model]
                    for i, cell in enumerate(cells):
                        out[i] = [x+y for x,y in zip(out[i],cell,strict=True)]
    for ext,arm in (('','joint'),('b','no0')):
        old = json.loads((HERE/('results407'+ext+'.json')).read_bytes())
        for name, data in old['archives'].items():
            for tag,entry in data.items():
                for mode in MODES:
                    ref = entry[('loss_' if mode=='loss' else '')+arm]
                    ours = groups[name][mode][tag][arm]
                    require(all(ours[k]==v for k,v in ref.items() if k in ours))
    return dict(summary=summary,groups=groups,calibration=bins,
                allocation_bounds=bounds,support=truth_counts)
