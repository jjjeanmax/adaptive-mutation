"""Remove batch and absolute ordinal only. Keep both windows and all observed comparisons."""
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path


def normalize(frame):
    # JSON decoding leaves no aliases. Remove only the local batch name.
    for key in frame['keys']+frame['demand']['attempts']:
        key[0] = 'batch'
    for row in frame['receipts']['rows']+frame['order']['workers']:
        row['attempt'][0] = 'batch'
    start = frame['scope']['base']
    for row in frame['order']['workers']:
        for name in ('before','after'):
            row[name] -= start
    for row in frame['order']['journal']:
        row['ordinal'] -= start
    frame['scope']['base'] = 0
    return json.dumps(frame,sort_keys=True,separators=(',',':'))


def run():
    groups = defaultdict(Counter)
    counts, records = Counter(), Counter()
    with gzip.open(Path(__file__).with_name('records.jsonl.gz')) as f:
        for line in f:
            row = json.loads(line)
            key = normalize(row['frame'])
            phase = row['truth']
            counts[phase] += 1
            groups[key][phase] += 1
    for tally in groups.values():
        if len(tally)!=2 or not tally['q0'] or len(set(tally.values()))!=1:
            raise ValueError('input not tied')
        label, = tally.keys()-{'q0'}
        records[label,tally[label]] += 1
    if sum(counts.values())!=7680:
        raise ValueError('incomplete archive')
    print('different inputs',len(groups),'classes by incident analogue and repeats',sorted(records.items()))
    print('best possible singletons, no error constraint',sum(max(t.values()) for t in groups.values()))
    print('upper bound with per-phase cap, before grouping',sum(n//20 for n in counts.values()))
    # With one singleton in one tied group exactly as many truths are lost
    # on the opposite side. Check if permitted losses can be allocated.
    # Construct a witness using groups with exactly one observation per
    # label. Spend the q0 error allowance first and never reuse a group.
    remaining = counts['q0']//20
    correct = 0
    for phase in sorted(counts.keys()-{'q0'}):
        quota = counts[phase]//20
        available = records[phase,1]
        if available < quota:
            raise ValueError('not enough distinct groups for this construction')
        extra = min(remaining,available-quota)
        remaining -= extra
        correct += quota + extra
    if remaining:
        raise ValueError('cannot attain the bound using these groups')
    print('achievable empirical maximum with cap and no time cost', correct)


if __name__ == '__main__':
    run()
