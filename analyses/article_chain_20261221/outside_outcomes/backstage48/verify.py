"""Offline replay of a retrospective linkage audit. No classifier, labels or actions."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

SNAPSHOT = Path(__file__).with_name('intervals.json')
PIN = '9214a3ce4b9a0391cce968e5a7b1e362f177409b5097ea87fbe5ef867de5e71f'


def digest(data):
    return sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def covers(job, clock, t, pad=0):
    interval = job[clock]
    return interval is not None and interval[0] - pad <= t < interval[1] + pad


def score(runs, clock='gh', pad=0):
    jobs = [job for pair in runs for job in pair]
    observed = [j for j in jobs if j['source'] is not None]
    out = dict(runs=len(runs), jobs=len(jobs), visible=len(observed),
               cancelled=sum(j['status'] == 'cancelled' for j in jobs),
               same_start=sum(j['gh'][0] == j['source'][0] for j in observed),
               same_end=sum(j['gh'][1] == j['source'][1] for j in observed),
               same_status=sum(j['status'] == j['source'][2] for j in observed),
               rows=0, inside=0, unique_run=0, unique_all=0, matched=0,
               matched_jobs=0, matched_cancelled=0, matched_unique=0, matched_inside=0)
    for pair in runs:
        for j in pair:
            if j['matches']:
                out['matched_jobs'] += 1
                out['matched_cancelled'] += j['status'] == 'cancelled'
            for i, t in enumerate(j['events']):
                own = covers(j, clock, t, pad)
                unique = own and sum(covers(k, clock, t, pad) for k in pair) == 1
                out['rows'] += 1
                out['inside'] += own
                out['unique_run'] += unique
                out['unique_all'] += own and sum(covers(k, clock, t, pad) for k in jobs) == 1
                if i in j['matches']:
                    out['matched'] += 1
                    out['matched_unique'] += unique
                    out['matched_inside'] += own
    return out


def verify(data):
    if digest(data) != PIN:
        raise ValueError('snapshot or source changed')
    return {group: dict(gh=score(rows), source=score(rows, 'source'),
                        expanded=score(rows, pad=10**9), contracted=score(rows, pad=-10**9))
            for group, rows in data.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--refresh', action='store_true',
                        help='compare public metadata in memory, without overwriting the snapshot')
    args = parser.parse_args()
    saved = json.loads(SNAPSHOT.read_text(encoding='utf-8'))
    result = verify(saved)
    if args.refresh:
        from source import collect
        latest = collect()
        if latest != saved:
            raise ValueError('live metadata differs from the saved evidence')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
