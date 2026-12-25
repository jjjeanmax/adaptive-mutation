"""Additional audit of identical first reports. No observer or scorer imports."""
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
from pathlib import Path
import sys


def check(ok):
    if not ok:
        raise ValueError('receiver pair audit failed')


def median(samples):
    ordered = sorted(samples)
    return sum(ordered[i] for i in ((len(ordered)-1)//2, len(ordered)//2)) / 2


def verify(folder):
    official = json.loads(Path(__file__).with_name('delivery131_result.json').read_bytes())
    views, truth = (folder / (name + '.jsonl.gz') for name in ('seen', 'truth'))
    check(official['sha256'] == [sha256(f.read_bytes()).hexdigest() for f in (views, truth)])
    with gzip.open(views, 'rt') as source:
        replies = dict((r['ref'], r) for r in map(json.loads, source))
    hist = defaultdict(Counter)
    count = Counter()
    spans = defaultdict(list)
    with gzip.open(truth, 'rt') as source:
        for record in map(json.loads, source):
            r1, r2 = record['runs']
            case, other = (r1, r2) if r1['measured'] else (r2, r1)
            key = 'one' if len(case['receipts']) == 1 else 'many'
            a = case['receipts'][0]
            z = case['receipts'][-1]
            obs = replies.pop(case['ref'])
            report = next(x for x in obs['replies'] if x['sample'][0] == 'K0000')
            check(report['channel'] == a['receiver'] and report['arrival'] == a['received'])
            check(report['sample'] == a['first'] and record['owner'] == obs['expected'])
            limit = other['receipts'][-1]['received'] - other['start']
            deadline = min(z['received'], case['start'] + limit, case['start'] + 250000000)
            d = report['delivered']
            spans[key].append(z['received'] - case['start'] - limit)
            count[key, 'n'] += 1
            count[key, 'before_last'] += int(d < min(z['received'], case['start'] + 250000000))
            count[key, 'before_paired'] += int(d < deadline)
            count[key, 'before_commit'] += int(d < min(z['committed'], case['start'] + 250000000))
            if key == 'many':
                # Include all the first observation content apart from keys and clocks.
                prefix = (obs['expected'], report['channel'], tuple(report['sample']))
                hist[prefix][z['receiver'] == obs['expected']] += 1
    check(not replies)
    for (key, metric), value in count.items():
        check(official['groups'][key][metric] == value)
    for key in spans:
        check(2*median(spans[key]) == sum(official['groups'][key]['difference_ns_middle_pair']))
    good = sum(max(c.values()) for c in hist.values())
    pairs = sum(min(c[False], c[True]) for c in hist.values())
    return dict(first_observation_groups=len(hist), same_count_both_classes=sum(
        c[True] == c[False] for c in hist.values()), opposite_pairs=pairs,
        max_correct=good, total=sum(sum(c.values()) for c in hist.values()))


if __name__ == '__main__':
    print(verify(Path(sys.argv[1])))
