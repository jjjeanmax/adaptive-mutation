"""DseWiki metadata only. Read two pinned public files in memory, retain aggregates."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.request import urlopen


URL = 'https://collusion.wiki/explorer/download/'
HASH = {
    'manifest.json': 'b6d53e16b5d9a6a0a98d4577238835ee7a574d7d10a8f1312330b4e626c6ba2b',
    'events.jsonl': '588584295f1c4a7c3d90b04075ab151504f165ff069534d935cda08853ec28b1',
}
HORIZONS = (60, 300, 3600)


def require(ok):
    if not ok:
        raise ValueError('archive or temporal invariant violated')


def read_public(name):
    with urlopen(URL + name + '.gz', timeout=60) as f:
        blob = gzip.decompress(f.read())
    require(sha256(blob).hexdigest() == HASH[name])
    return blob


def seconds(t):
    require(t.endswith('Z'))
    return int(datetime.fromisoformat(t.replace('Z', '+00:00')).timestamp())


def metrics(rows):
    # Fixed deciles, left closed. The last bin also contains one.
    bins = defaultdict(list)
    for p, y in rows:
        bins[min(9, int(p * 10))].append((p, y))
    def mean(xs):
        n = len(xs)
        return dict(n=n, positives=sum(y for p, y in xs),
                    mean_probability=sum(p for p, y in xs) / n,
                    frequency=sum(y for p, y in xs) / n)
    cal = {str(b): mean(group) for b, group in sorted(bins.items())}
    return dict(**mean(rows), brier=sum((p - y)**2 for p, y in rows) / len(rows),
                ece=sum(b['n'] * abs(b['mean_probability'] - b['frequency'])
                        for b in cal.values()) / len(rows), deciles=cal)


def features(times, removed, request):
    cut = request - 2
    n = bisect_left(times, cut)
    return (bisect_left(removed, cut) > 0,
            n > bisect_left(times, request - 300), n >= 2)


def predict(cases, writes, deletes, h):
    # For each prediction update only from windows which ended strictly
    # before the guarded cutoff. Exclude every observation at the cutoff.
    pending = sorted(cases, key=lambda x: x[1])
    i = wins = 0
    history = defaultdict(Counter)
    forecasts = []
    for req, end, page in sorted(cases):
        while i < len(pending) and pending[i][1] + h < req - 2:
            old, start, key = pending[i]
            require(old <= start < req - 2)
            events = writes[key]
            y = int(bisect_right(events, start) < bisect_right(events, start + h))
            history[features(events, deletes[key], old)][y] += 1
            wins += y
            i += 1
        cell = history[features(writes[page], deletes[page], req)]
        base = (wins + 1) / (i + 2)
        estimate = (cell[1] + 8 * base) / (sum(cell.values()) + 8)
        forecasts.append((end, page, base, estimate, i))
    out = []
    for end, page, base, estimate, _ in forecasts:
        times = writes[page]
        y = int(bisect_right(times, end) < bisect_right(times, end + h))
        out.append((base, estimate, y))
    return dict(no_training=sum(r[-1] == 0 for r in forecasts),
                max_training=forecasts[-1][-1],
                baseline=metrics([(p, y) for p, _, y in out]),
                history=metrics([(q, y) for _, q, y in out]))


def main():
    manifest = json.loads(read_public('manifest.json'))
    cutoff = manifest['recreation_source']['cutoff_unix_ts']
    rows = list(map(json.loads, read_public('events.jsonl').splitlines()))
    require(len(rows) == 19913)
    local = [r for r in rows if r.get('wiki') == 'dse']
    deletes, writes = defaultdict(list), defaultdict(list)
    events = defaultdict(list)
    eligible = {}
    for r in local:
        page = r['page_key']
        if r['event_type'] == 'delete':
            end = seconds(r['success_time'])
            require(r['success_observed'] and end == seconds(r['time']))
            deletes[page].append(end)
            if end < cutoff:
                req = seconds(r['request_time'])
                require(req <= end and r['event_id'] not in eligible)
                eligible[r['event_id']] = (req, end, page)
        else:
            require(r['event_type'] in ('save', 'revert'))
            when = seconds(r['time'])
            events[page, when].append(r['event_id'])
            writes[page].append(when)
    require(len(eligible) == 433)
    for entries in (writes, deletes):
        for v in entries.values():
            v.sort()
    cases = list(eligible.values())
    require(max(end for _, end, _ in cases) + max(HORIZONS) < max(t for _, t in events))
    scores = {str(h): predict(cases, writes, deletes, h) for h in HORIZONS}

    # Relations are evaluated only after computing all predictions and scores.
    linked = set()
    for r in local:
        if r.get('relation_type') == 'first_recreation_of':
            refs = r['related_event_id']
            for key in refs if isinstance(refs, list) else [refs]:
                require(key in eligible)
                linked.add((key, r['event_id']))
    reconstructed = set()
    for key, (_, end, page) in eligible.items():
        times = writes[page]
        j = bisect_right(times, end)
        require(j == bisect_left(times, end))
        if j < len(times):
            entry, = events[page, times[j]]
            reconstructed.add((key, entry))
    require(reconstructed == linked)
    return dict(sha256=HASH, cutoff=cutoff, rows=len(rows), eligible=len(cases),
                pages=len({r[2] for r in cases}), linked=len(linked),
                verified=len(reconstructed & linked), distinct_writes=len({r[1] for r in linked}),
                outcomes=scores)


if __name__ == '__main__':
    data = main()
    path = Path(__file__).with_suffix('.json')
    if sys.argv[1:] == ['--record']:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(json.dumps(data, sort_keys=True, indent=2) + '\n')
    else:
        require(not sys.argv[1:] and json.loads(path.read_bytes()) == data)
    print(data['eligible'], data['verified'])
    for h, row in data['outcomes'].items():
        print(h, row['baseline']['positives'], row['no_training'], row['max_training'])
        for k in ('baseline', 'history'):
            print(k, *(round(row[k][n], 6) for n in ('mean_probability', 'frequency', 'brier', 'ece')))
