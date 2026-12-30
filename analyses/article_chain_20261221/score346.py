"""Condition on each candidate line, then bound scores over all serial assignments."""
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture346 as c
from capture346 import HERE, DEST, H, check, MODES, NAMES, own
from bounds224 import blocks

OUT = HERE/'scores346.json'


def reference(rec):
    times = [e['time_s'] for e in rec['truth']]
    direct = own.direct(rec)
    index = {k:j for j,(k,e) in enumerate(sorted(direct.items(), key=lambda p:p[1]['received_s']))
             if e['received_s'] < rec['observation_end_s']}
    order = list(index)
    phases = [rec['truth'][bisect_right(times,direct[k]['received_s'])-1]['state'] for k in order]
    known = {}
    coupled = []
    for group, roles in blocks(direct, rec['clients']):
        kept = [(j, index[k]) for j,k in enumerate(group) if k in index]
        amb = []
        for j,i in kept:
            lanes = {v[j] for v in roles}
            if len(lanes) == 1:
                a = lanes.pop()
                known[i] = a, a*phases[i]
            else:
                amb.append((j,i))
        if amb:
            coupled.append(tuple(sorted({tuple((i,v[j],phases[i]*v[j]) for j,i in amb)
                                         for v in roles})))
    check(len(index) == len(known) + sum(len(x[0]) for x in coupled))
    return known, coupled, direct, order


def align(rec, name, prior, known, direct, order):
    """Match positions to the old, shorter logs without adding data to inference."""
    labels = [[], []]
    for j in sorted(known):
        labels[known[j][0]].append(j)
    focus, wrong = set(), set()
    for line in (0,1):
        key, rows = next(prior)
        check(key == name)
        expected = set()
        last = None
        for j in labels[line]:
            e = direct[order[j]]
            if last == ('O', 200) and c.operation(e) == 'C':
                expected.add(j)
            last = c.operation(e), e['status']
        local = set()
        for k, *_, ans in rows:
            j = labels[line][k]
            check(j not in local)
            local.add(j)
            q = known[j][1]
            if ans[1] != 1 << q:
                check(q == 1 and ans[1] == 8)
                wrong.add(j)
        check(expected == local)
        focus.update(local)
    return focus, wrong


def add(row, x, q, old):
    truth = 1 << q
    row['n'] += 1
    row['exact'] += x == truth
    row['excluded'] += not (x & truth)
    row['multiple'] += x.bit_count() > 1
    row['new'] += bool(old & truth) and not x & truth
    row['gained'] += x == truth and old != truth
    row['lost'] += x != truth and old == truth
    row['diff'] += x != old


def gaps(t):
    return (5*t['exact']-4*t['n'], t['n']-20*t['excluded'])


def bounds(grouped, col, start, arm, known):
    """Compute each additive extreme over whole feasible blocks separately."""
    lo = [list(gaps(t)) for t in known]
    ranks = ['exact', 'excluded', 'new']
    result = Counter()
    for field in ranks:
        result[field+'_min'] = result[field+'_max'] = sum(t[field] for t in known)
    for choices in grouped:
        poss = []
        for seq in choices:
            table = [Counter() for q in range(6)]
            for j, line, q in seq:
                row = col[j]
                base = 5*line if start == 'line' else 10
                add(table[q], row[base+arm], q, row[base])
            poss.append(table)
        for q in {q for seq in choices for _,_,q in seq}:
            for k in (0, 1):
                lo[q][k] += min(gaps(tab[q])[k] for tab in poss)
        for field in ranks:
            xs = [sum(t[field] for t in tab) for tab in poss]
            result[field+'_min'] += min(xs)
            result[field+'_max'] += max(xs)
    result['n'] = len(col)
    return result, all(min(pair) >= 0 for pair in lo)


def score(pin):
    raw = DEST.read_bytes()
    check(H(raw) == pin)
    doc = json.loads(zlib.decompress(raw))
    check(doc['pins'] == c.pins())
    prior = iter(json.loads(zlib.decompress(c.prior.OUT.read_bytes()))['rows'])
    totals, all_bounds, gates, samples = (defaultdict(Counter) for _ in range(4))
    fatal = Counter()
    clock = defaultdict(list)
    peaks = Counter()
    for name in ('r04','r05','r06'):
        check(len(doc['records'][name]) == dict(r04=24, r05=36, r06=216)[name])
        for rec, store in zip(c.runs(name), doc['records'][name], strict=True):
            known, coupled, direct, order = reference(rec)
            focus, errors = align(rec, name, prior, known, direct, order)
            complete = len({v for _, v in known.values()}) == 6
            samples[name].update(n=len(order), known=len(known), missing=len(order)-len(known),
                                 blocks=len(coupled), focus=len(focus), errors=len(errors),
                                 records=1, complete=complete)
            for mode,(last,stop,hexdata) in zip(MODES, store, strict=True):
                key = name+'/'+mode
                buf = bytes.fromhex(hexdata)
                check(len(buf) == 25*len(order))
                col = [buf[i:i+25] for i in range(0,len(buf),25)]
                if stop:
                    fatal[key+'/'+stop] += 1
                    fatal[key+'/affected'] += len(col)-last
                for row in col:
                    size = int.from_bytes(row[15:17], 'big')
                    peaks[key] = max(peaks[key],size)
                    samples[key]['ambiguous_history'] += size > 1
                    clock[key].append(int.from_bytes(row[17:], 'big'))
                for kind in ('line','common'):
                    for arm, name_arm in enumerate(NAMES):
                        label = key+'/'+kind+'/'+name_arm
                        six = [Counter() for _ in range(6)]
                        for j, (line,q) in known.items():
                            pos = 5*line if kind == 'line' else 10
                            row = col[j]
                            x, base = row[pos+arm], row[pos]
                            add(six[q], x, q, base)
                            if j in focus:
                                add(totals[label+'/reads'], x, q, base)
                            if j in errors:
                                add(totals[label+'/four'], x, q, base)
                                samples[label+'/answers'][str(x)] += 1
                        for q, counter in enumerate(six):
                            totals[label+'/q'+str(q)].update(counter)
                            totals[label].update(counter)
                        stable, robust = bounds(coupled, col, kind, arm, six)
                        all_bounds[label].update(stable)
                        if complete:
                            valid = all(min(gaps(t)) >= 0 for t in six)
                            if arm == 0:
                                ref = valid, robust
                            gates[label].update(n=1, known=valid, robust=robust,
                                                regressed=ref[0] and not valid,
                                                regressed_robust=ref[1] and not robust)
    timing = {}
    for key, ns in clock.items():
        ns.sort()
        timing[key] = dict(n=len(ns), in250=bisect_right(ns,250_000_000),
                           median=ns[len(ns)//2], p99=ns[(99*len(ns)-1)//100], maximum=ns[-1])
    check(sum(samples[n]['focus'] for n in ('r04','r05','r06')) == 17314)
    check(next(prior)[0] == 'r08' and c.pins() == doc['pins'] and H(DEST.read_bytes()) == pin)
    return dict(sha256=pin, samples=samples, failures=fatal, peaks=peaks, elapsed_ns=timing,
                known=totals, bounds=all_bounds, gates=gates)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    seal = json.loads((HERE/'seal346.json').read_bytes())['sha256']
    check(sys.argv[1] == seal)
    raw = (json.dumps(score(seal), sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[2:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes() == raw)
    print(H(raw))
