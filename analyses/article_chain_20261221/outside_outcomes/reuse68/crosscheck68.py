"""Second aggregate calculation on original records. No estimator imports."""
from bisect import bisect_left
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'recipient54'))
from receipt54 import traces, GOODS, CANCEL, INVOICE, check, details


def assign(goods, demands):
    """Process demands in chronological order, using the oldest available receipt."""
    n = 0
    for t in demands:
        if n < len(goods) and goods[n] < t:
            n += 1
    return n


def survivors(goods, cancellations):
    """Check all possible surviving identities by explicitly omitting each."""
    if not cancellations:
        return len(goods),len(goods)
    if assign(goods,cancellations) != len(cancellations):
        return None
    union = 0
    for j in range(len(goods)):
        left = goods[:j] + goods[j+1:]
        union += assign(left,cancellations) == len(cancellations)
    # The last cancellation can take any eligible receipt by exchanging it
    # with the receipt it otherwise took, or it was already taken earlier.
    return union, len(goods) - bisect_left(goods,cancellations[-1])


def recount(path):
    counts = Counter()
    for trace in traces(path):
        fields = details(trace)
        if fields['Goods Receipt'] != 'true':
            continue
        events = {GOODS:[],CANCEL:[],INVOICE:[]}
        for e in trace.findall('event'):
            row = details(e)
            if row['concept:name'] in events:
                events[row['concept:name']].append(datetime.fromisoformat(row['time:timestamp']))
        goods, cancellations, invoices = (sorted(events[k]) for k in (GOODS,CANCEL,INVOICE))
        if not invoices:
            continue
        counts['invoices'] += len(invoices)
        counts['max_ignore'] += assign(goods,invoices)
        if assign(goods,cancellations) == len(cancellations):
            counts['eligible'] += len(invoices)
            counts['max_reserved'] += assign(goods,sorted(invoices+cancellations)) - len(cancellations)
        latest = {}
        for t, n in Counter(invoices).items():
            candidates = goods[:bisect_left(goods,t)]
            revoked = cancellations[:bisect_left(cancellations,t)]
            possible = survivors(candidates,revoked)
            if possible is None:
                counts['incompatible_prefix'] += n
                continue
            union, common = possible
            counts['union_sum'] += union*n
            counts['intersection_sum'] += common*n
            if union == 1:
                counts['unique'] += n
                index = len(candidates)-1
                counts['survivor_strict_repeat'] += n if index in latest else 0
                latest[index] = t
            elif len(candidates) - len(revoked) == 1:
                counts['one_ambiguous'] += n
    return counts


if __name__ == '__main__':
    check(len(sys.argv)==2)
    result = recount(Path(sys.argv[1]))
    reference = json.loads((HERE/'counts.json').read_bytes())['results']['all_rows']['required']
    check(all(reference[key] == n for key,n in result.items()) and len(result) == 10)
    print(dict(result))
