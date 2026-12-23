"""Event-time prefix test. Only group counts can be written or printed."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
from decimal import Decimal
import gzip
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from urllib.request import urlopen
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
SAVED = ROOT / 'counts.json'
BASE = 'https://data.4tu.nl/file/'
MAIN = ('34c3f44b-3101-4ea9-8281-e38905c68b8d/f3aec4f7-d52c-4217-82f4-57d719a8298c',
        29658747, '183c5e5189282779c811c78c33ff936351b3dd201165d612211fc220936f8249')
OFFERS = ('cc497753-1175-41f6-a107-425787c54266/9d3ba048-b811-46c0-af62-63d72769a453',
          5010479, 'eebd1f25ce53c28a4331fa411d679a504efda28382ff40bb16d90c183c88eb91')
CREATED, RETURN, ACCEPT = 'O_Create Offer', 'O_Returned', 'O_Accepted'
CLOSED = {'O_Cancelled', 'O_Refused', ACCEPT}
RULES = ('sole', 'oldest', 'newest', 'sent', 'returned')
COHORTS = ('equal', 'any_equal_pair')
LABELS = ('Selected', 'Accepted')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def archive(spec):
    path, size, pin = spec
    with urlopen(BASE + path, timeout=90) as f:
        blob = f.read(size+1)
    require(len(blob) == size and sha256(blob).hexdigest() == pin, 'archive changed')
    return blob


def traces(blob):
    # Parse only the two pinned XES exports, without external libraries.
    def fields(elem):
        return {f.get('key'): f.get('value') for f in elem if 'key' in f.attrib}
    with gzip.GzipFile(fileobj=BytesIO(blob)) as stream:
        for _, trace in ET.iterparse(stream):
            if trace.tag.rsplit('}', 1)[-1] != 'trace':
                continue
            events = (fields(e) for e in trace if e.tag.rsplit('}', 1)[-1] == 'event')
            yield fields(trace), (r for r in events if r['concept:name'].startswith('O_'))
            trace.clear()


def stamp(row):
    t = datetime.fromisoformat(row['time:timestamp'].replace('Z', '+00:00'))
    require(t.utcoffset() is not None, 'missing zone')
    return t


def offer_header(record):
    amount = Decimal(record['OfferedAmount'])
    flags = tuple(record[f] for f in LABELS)
    require(amount.is_finite() and all(v in ('true', 'false') for v in flags), 'header')
    return amount, tuple(v == 'true' for v in flags)


def load():
    # The second export is a view of the first, not an independent labeler.
    event_index, jobs, apps = {}, {}, set()
    for trace, stream in traces(archive(MAIN)):
        app = trace['concept:name']
        require(app and app not in apps, 'application id')
        apps.add(app)
        for e in stream:
            kind, eid = e['concept:name'], e['EventID']
            require(eid and eid not in event_index, 'event id')
            if kind == CREATED:
                jobs[eid] = app, offer_header(e)
            event_index[eid] = (app, e.get('OfferID'), kind, stamp(e))

    totals = [len(apps), len(jobs), len(event_index)]
    by_app, audit = defaultdict(dict), defaultdict(dict)
    for trace, stream in traces(archive(OFFERS)):
        app, oid = trace['ApplicationID'], trace['concept:name']
        amount, flags = offer_header(trace)
        require(jobs.pop(oid, None) == (app, (amount, flags)), 'unmatched offer')
        steps = []
        for e in stream:
            kind, eid, time = e['concept:name'], e['EventID'], stamp(e)
            require((eid if kind == CREATED else e['OfferID']) == oid, 'wrong offer event')
            require(event_index.pop(eid, None) == (app, e.get('OfferID'), kind, time),
                    'mismatched event')
            steps.append((time, kind))
        created, = [t for t, k in steps if k == CREATED]
        require(created <= min(steps)[0], 'event before creation')
        by_app[app][oid] = (created, amount, sorted(steps))
        audit[app][oid] = flags
    require(not jobs and not event_index, 'missing events')
    return totals + [len(by_app)], by_app, audit


def prefix(offers, t):
    # Dates break ties only for the two explicit chronological rules.
    visible = {k: (birth, value, tuple(step for u, step in events if u < t))
               for k, (birth, value, events) in offers.items() if birth < t}
    open_now = {k: info for k, info in visible.items() if not CLOSED.intersection(info[2])}
    return visible, open_now


def unique(options):
    ids = list(options)
    return ids[0] if len(ids) == 1 else None


def predict(candidates):
    def extreme(fn):
        at = fn((r[0] for r in candidates.values()), default=None)
        return unique(k for k, (birth, _, _) in candidates.items() if birth == at)
    return (unique(candidates), extreme(min), extreme(max),
            unique(k for k, (_, _, h) in candidates.items() if any(s.startswith('O_Sent') for s in h)),
            unique(k for k, (_, _, h) in candidates.items() if RETURN in h))


def outcome(answer, truth):
    return 2 if answer is None else int(answer != truth)


def fresh():
    return dict(cases=0, absent=0, closed=0, open_counts=[0]*3,
                same_history=0, same_as_target=0,
                rules={rule: [0]*3 for rule in RULES},
                flags={name: [0]*3 for name in LABELS})


def assess(by_app, flags, endpoint):
    out = dict(missing=0, tied=0, known=0, cohorts={name: fresh() for name in COHORTS})
    for app, offers in by_app.items():
        events = [(t, key) for key, (_, _, steps) in offers.items()
                  for t, kind in steps if kind == endpoint]
        if not events:
            out['missing'] += 1
            continue
        t = min(u for u, _ in events)
        actual = unique({key for u, key in events if u == t})
        if actual is None:
            out['tied'] += 1
            continue
        out['known'] += 1
        visible, remaining = prefix(offers, t)
        amounts = {value for _, value, _ in visible.values()}
        if len(visible) == len(amounts):
            continue
        decisions = predict(remaining)
        hist = Counter(row[2] for row in remaining.values())
        # Full-trace flags are consulted only here, after the predictions.
        final = tuple(unique(k for k, pair in flags[app].items() if pair[j]) for j in range(2))
        for name, row in out['cohorts'].items():
            if name == 'equal' and len(amounts) != 1:
                continue
            row['cases'] += 1
            row['absent'] += actual not in visible
            row['closed'] += actual in visible and actual not in remaining
            row['open_counts'][min(2, len(remaining))] += 1
            row['same_history'] += any(n >= 2 for n in hist.values())
            row['same_as_target'] += actual in remaining and hist[remaining[actual][2]] >= 2
            for key, ans in zip(RULES, decisions, strict=True):
                row['rules'][key][outcome(ans, actual)] += 1
            for flag, choice in zip(LABELS, final, strict=True):
                row['flags'][flag][outcome(choice, actual)] += 1
    return out


def collect():
    totals, apps, flags = load()
    results = {}
    flipped = {a: {k: (not x, not y) for k, (x, y) in group.items()}
               for a, group in flags.items()}
    for kind in (RETURN, ACCEPT):
        result = assess(apps, flags, kind)
        other = assess(apps, flipped, kind)
        for cohort in COHORTS:
            require(result['cohorts'][cohort]['rules'] == other['cohorts'][cohort]['rules'],
                    'flag leakage')
        results[kind] = result
    return dict(pins=[MAIN[2], OFFERS[2]], totals=totals, results=results)


def check(summary):
    require(summary['pins'] == [MAIN[2], OFFERS[2]], 'source versions')
    require(summary['totals'][:3] == [31509, 42995, 193849], 'archive size')
    for kind in (RETURN, ACCEPT):
        out = summary['results'][kind]
        require(out['known'] + out['missing'] + out['tied'] == summary['totals'][3], 'endpoint')
        strict, broad = (out['cohorts'][k] for k in COHORTS)
        require(0 <= strict['cases'] <= broad['cases'] <= out['known'], 'cohorts')
        for s in (strict, broad):
            n = s['cases']
            require(0 <= s['absent'] + s['closed'] <= n
                    and 0 <= s['same_as_target'] <= s['same_history'] <= s['open_counts'][2],
                    'eligibility')
            require(s['open_counts'][1] == sum(s['rules']['sole'][:2]), 'sole')
            for vec in (s['open_counts'], *s['rules'].values(), *s['flags'].values()):
                require(len(vec) == 3 and all(type(k) is int and k >= 0 for k in vec)
                        and sum(vec) == n, 'counts')


if __name__ == '__main__':
    args = argparse.ArgumentParser()
    args.add_argument('--live', action='store_true')
    saved = json.loads(SAVED.read_bytes())
    check(saved)
    if args.parse_args().live:
        require(saved == collect(), 'aggregate mismatch')
    print(json.dumps(saved))
