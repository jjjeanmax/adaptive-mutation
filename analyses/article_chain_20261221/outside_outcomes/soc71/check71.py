"""Second, local-only GUIDE v2 calculation. No row, key or score is exported."""
from argparse import ArgumentParser
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from hashlib import file_digest
import json
from math import fsum
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'soc65'))
from guide import absorb, descriptor

SHA = 'fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3'
DAY = 86400 * 1_000_000
GRADES = {'TruePositive': 1, 'BenignPositive': 0, 'FalsePositive': None}


def ensure(condition):
    if not condition:
        raise ValueError('Aggregate verification failed')


def inputs(path):
    ensure(path.stat().st_size == 1087963831)
    with path.open('rb') as raw:
        ensure(file_digest(raw, 'sha256').hexdigest() == SHA)
    with path.open(encoding='utf-8-sig', newline='') as stream:
        cases, histogram = absorb(stream)
    with path.open('rb') as raw:
        ensure(file_digest(raw, 'sha256').hexdigest() == SHA)
    ensure(len(cases) == 303220 and sum(histogram.values()) == 4147992)
    ensure(len({org for org,_ in cases}) == 4400)
    return cases


def histories(stamps, t):
    earlier = bisect_left(stamps, t)
    old = bisect_left(stamps, t-DAY)
    return earlier, earlier-old, old


def cohort(cases):
    # Index every case, including FP, before looking up the positions of earlier dates.
    by_org, by_key = defaultdict(list), defaultdict(list)
    intern, labels, mask = {}, [], Counter()
    for (org, _), case in cases.items():
        ensure(case.when is not None and case.when >= 0 and case.grade in GRADES)
        code = intern.setdefault(descriptor(case, 6), len(intern))
        by_org[org].append(case.when)
        by_key[org, code].append(case.when)
        y = GRADES[case.grade]
        if y is not None:
            labels.append((org, code, case.when, y))
            mask[org, code] |= 1 << y
    for index in by_key, by_org:
        for stamps in index.values():
            stamps.sort()
    # The outcome-derived mask never enters a lookup. It is for reporting only.
    for org, code, t, y in labels:
        same = histories(by_key[org, code], t)
        all_cases = histories(by_org[org], t)
        ensure(all(0 <= a <= b for a,b in zip(same, all_cases)))
        yield org, code, y, mask[org, code] == 3, same, all_cases


def group(n):
    return bisect_right((1,2,5,20), n)


def project(row, kind, window):
    _, code, _, _, same, total = row
    if kind == 'six':
        return code
    count = (total if kind == 'total' else same)[window]
    return code, int(count > 0) if kind == 'seen' else group(count)


def conflict(rows, keys):
    # Intersection of the two multisets counts each matched example at most once.
    sides = Counter(), Counter()
    for (org, _, y, _, _, _), key in zip(rows, keys, strict=True):
        sides[y][org, key] += 1
    common = sides[1] & sides[0]
    return dict(n=len(rows), groups=len(sides[1] | sides[0]), mixed=len(common),
                pairs=sum(common.values()), orgs=len({k[0] for k in common}),
                tp=sum(sides[1][k] for k in common), bp=sum(sides[0][k] for k in common))


def learn(rows, keys):
    table = defaultdict(lambda: [0,0])
    for (org, _, y, _, _, _), key in zip(rows, keys, strict=True):
        if org % 5 <= 2:
            table[key][0] += y
            table[key][1] += 1
    return dict(table)


def compare(records):
    # Each row has weight one. Carry integer numerators through all threshold tests.
    bins = [[0, 0, []] for _ in range(10)]
    differences = defaultdict(list)
    losses = defaultdict(list)
    flips, selective, source = Counter(), [[0]*3 for _ in range(2)], Counter()
    for org, y, method, (pos, n), (first, m) in records:
        ensure(0 <= pos <= n and n and 0 <= first <= m and m)
        source[method] += 1
        b = bins[min(9, (10*pos)//n)]
        b[0] += 1
        b[1] += y
        b[2].append(pos/n)
        vote = 1 if 20*pos >= 19*n else 0 if 20*pos <= n else None
        selective[y][2 if vote is None else int(vote != y)] += 1
        now, before = (2*pos >= n) == y, (2*first >= m) == y
        flips[before,now] += 1
        loss = (n*y-pos)**2
        old = (m*y-first)**2
        losses[org].append(loss/n**2)
        differences[org].append((loss*m**2 - old*n**2)/(n*m)**2)
    n = sum(source.values())
    change = [round(fsum(v)/len(v),12) for v in differences.values()]
    ensure(n == sum(map(sum,selective)) == sum(flips.values()) == sum(b[0] for b in bins))
    return dict(n=n, orgs=len(losses), support=dict(source),
                brier=round(fsum(fsum(v) for v in losses.values())/n,12),
                macro=round(fsum(fsum(v)/len(v) for v in losses.values()) / len(losses),12),
                ece=round(fsum(abs(tp-fsum(ps)) for _,tp,ps in bins)/n,12),
                bins=[[size,tp,round(fsum(ps),9)] for size,tp,ps in bins],
                org_changes=[sum(x<0 for x in change), sum(x>0 for x in change), change.count(0)],
                correct=flips[False,True]+flips[True,True],
                recovered=flips[False,True], lost=flips[True,False],
                tp=selective[1], bp=selective[0])


def assess(rows, keys, base, rate, kind, minimum):
    table = learn(rows, keys) if kind not in ('rate','six') else {}
    samples = defaultdict(list)
    for (org, code, y, mixed, _, _), key in zip(rows, keys, strict=True):
        split = org % 5
        if split < 3:
            continue
        reference = base.get(code, rate)
        if kind == 'rate':
            source, prob = 'rate', rate
        elif key in table and table[key][1] >= minimum:
            source, prob = 'extended', table[key]
        else:
            source, prob = ('six' if code in base else 'rate'), reference
        item = org, y, source, prob, reference
        samples[split,False].append(item)
        if mixed:
            samples[split,True].append(item)
    return {name:compare(samples[split, mixed])
            for split,mixed,name in ((3,False,'control'),(3,True,'control_mixed'),
                                     (4,False,'final'),(4,True,'final_mixed'))}


def calculate(rows):
    ensure(len(rows) == 210755)
    splits = {}
    for split in (2,3,4):
        subset = [(org, y) for org, _, y, *_ in rows if max(2,org % 5) == split]
        splits[split] = dict(n=len(subset), tp=sum(y for _,y in subset), orgs=len({o for o,_ in subset}))
    ensure(sum(x['orgs'] for x in splits.values()) == 2602)
    rate = (splits[2]['tp'],splits[2]['n'])
    raw = [r[1] for r in rows]
    base = learn(rows,raw)
    pairs = {'six': conflict(rows, raw)}
    ensure(pairs['six']['pairs'] == 3671 and pairs['six']['mixed'] == 808)
    models = {k:assess(rows,raw,base,rate,k,1) for k in ('rate','six')}
    for win, period in enumerate(('all','day','old')):
        for kind in ('seen','same','total'):
            keys = [project(r,kind,win) for r in rows]
            name = period+'_'+kind
            pairs[name] = conflict(rows,keys)
            # Every conflicting extended key refines a conflicting six-field key.
            ensure(pairs[name]['pairs'] <= pairs['six']['pairs'])
            for minimum in (1,20):
                models[name+'_'+str(minimum)] = assess(rows,keys,base,rate,kind,minimum)
    return dict(splits=splits, conflicts=pairs, models=models)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('csv', type=Path)
    parser.add_argument('--all', action='store_true', help='include all aggregate diagnostics')
    args = parser.parse_args()
    ensure(histories([0, DAY, DAY, 2*DAY, 2*DAY], 2*DAY) == (3,2,1))
    ensure(list(map(group, [0,1,2,4,5,19,20])) == [0,1,2,2,3,3,4])
    result = calculate(list(cohort(inputs(args.csv))))
    if not args.all:
        result['models'] = {name:{which:{k:v for k,v in model[which].items() if k != 'bins'}
                                 for which in ('final','final_mixed')}
                            for name,model in result['models'].items()
                            if name in ('rate','six','all_same_1','all_same_20')}
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
