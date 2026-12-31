"""Cross-check a single-job selection rule on a previously archived incident.

This test uses event times rather than arrival times. No requests are issued.
"""
from bisect import bisect_left
from collections import Counter
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).parent
SNAPSHOT = HERE / 'outside_outcomes' / 'backstage48' / 'intervals.json'
PIN = '9214a3ce4b9a0391cce968e5a7b1e362f177409b5097ea87fbe5ef867de5e71f'
SECOND = 10 ** 9
CUTS = (90, 120, 240, 480)


def select(events, right):
    counts = [bisect_left(line, right) for line in events]
    if counts.count(max(counts)) != 1:
        return None
    return counts.index(max(counts))


def read():
    raw = json.loads(SNAPSHOT.read_bytes())
    encoded = json.dumps(raw, sort_keys=True, separators=(',', ':')).encode()
    if hashlib.sha256(encoded).hexdigest() != PIN:
        raise ValueError('different snapshot')
    return raw


def trial(runs, secs, method='most'):
    result = Counter()
    for pair in runs:
        if len(pair) != 2 or any(job['source'] is None for job in pair):
            result.update(unseen=1)
            continue
        right = min(job['gh'][0] for job in pair) + secs * SECOND
        events = [job['events'] for job in pair]
        if method == 'most':
            idx = select(events, right)
            # Recount by direct iteration, with ties left undecided.
            a,b = (sum(t < right for t in line) for line in events)
            if idx != (None if a == b else int(a < b)):
                raise ValueError('selection mismatch')
        elif method == 'start':
            times = [(job['gh'][0], i) for i,job in enumerate(pair) if job['gh'][0] < right]
            idx = min(times)[1] if len(set(t for t,_ in times)) == len(times) else None
        else:
            raise ValueError('unknown method')
        marked = {i:min(e[j] for j in job['matches']) for i,(job,e) in
                  enumerate(zip(pair,events,strict=True)) if job['matches']}
        first = min(marked.values(), default=None)
        result.update(runs=1,marked=len(marked),multiple=int(len(marked)>1),
                      tied=int(idx is None),picked=int(idx is not None),
                      hit=int(idx in marked),before_own=int(idx in marked and right < marked[idx]),
                      before_any=int(idx in marked and right < first),
                      before_first_event=int(first is not None and right < first),
                      first_job=int(idx in marked and right < first and first==marked[idx]),
                      all_marked=int(idx in marked and len(marked)==1),
                      all_before=int(idx in marked and len(marked)==1 and right < first),
                      alive=int(idx is not None and pair[idx]['gh'][0] <= right < pair[idx]['gh'][1]))
    return dict(result)


def summary():
    return {key:{str(s):trial(rows,s,method) for s in CUTS}
            for name,rows in read().items() for method in ('most','start')
            for key in [name if method == 'most' else name+'_start']}


if __name__ == '__main__':
    data = summary()
    archive = HERE / 'external423b.json'
    if archive.exists() and data != json.loads(archive.read_bytes()):
        raise ValueError('summary changed')
    print(json.dumps(data, sort_keys=True, separators=(',', ':')))
