"""Offline checks of report 304 using published summaries. No logs needed."""
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys
from score304 import evaluate

HERE = Path(__file__).resolve().parent
SEALS = {
    'forecasts304': '972f8668e8f90170e098cca2ce29f9d100fc31f4e0bcef187605e030ec47f042',
    'forecasts304c': '1e5d50d4f048d9f4485e2e53bf11c3573cf8a8a953d299dec6e376b9a02ad47f',
    'transfer304': '3132e1ca2b2e5cbe4203abb3ede3fd90c182703a31567fe7bb315bc0552c5e30',
}


def load(name):
    data = (HERE / (name+'.json')).read_text('utf8')
    if name in SEALS:
        assert hashlib.sha256(data.encode()).hexdigest() == SEALS[name]
    return json.loads(data)


def versions(rows, pub):
    correct = Counter()
    for r in rows:
        def at(field, active=False, offset=0):
            t = datetime.fromisoformat(r[field])
            valid = []
            for start, end, v, _, _ in pub[r['arch']]:
                s = datetime.fromisoformat(start)
                if s < t and (not active or end is None or t < datetime.fromisoformat(end)):
                    valid.append((s, v))
            valid.sort(reverse=True)
            return valid[offset][1] if len(valid) > offset else None
        pred = dict(dispatch=at('dispatch'), actual=at('at'), active=at('at', True),
                    active_dispatch=at('dispatch', True), end_lost=at('at'),
                    no_clock=None, no_last=at('at', offset=1))
        assert pred == r['estimates'], r['job']
        assert r['dispatch'] < r['at'] < r['completed']
        assert r['query'][2:4] == [r['arch'], 'liblzma5']
        correct.update(k for k, v in pred.items() if v == r['query'][-1])
    assert correct == dict(dispatch=137, actual=150, active=215, active_dispatch=201,
                           end_lost=150, no_last=86)
    print('Version counts', correct)


def main():
    frozen, triple, new = [load(n)['forecasts'] for n in SEALS]
    obs, direct, transfer = map(load, ['observations304', 'direct304', 'other304'])
    assert evaluate(obs['rows']) == load('scores304')
    rows = obs['rows'] + transfer['records']
    by_job = {r['job']: r for r in rows}
    assert len(rows) == len(by_job) == 215 and len({r['source'] for r in rows}) == 98
    assert sum(bool(r['buildinfo_sha256']) for r in rows) == 213
    versions(rows, obs['publications'])
    for p in frozen + triple + new:
        links = (p['dispatch'] if isinstance(p['dispatch'], dict)
                 else {'amd64': (p['job'], p['dispatch'])})
        for arch, (job, time, *_) in links.items():
            r = by_job[job]
            assert (r['source'], r['revision'], r['arch'], r['notice'], r['dispatch']) == (
                p['name'], p['version'], arch, p['notice'], time)
            assert p['accepted'] < time
            if 'arms' in r:
                assert r['arms'] == p['arms']
    steps = direct['records'] + transfer['confirmation']
    audit = {z['job']: z for z in steps}
    assert len(audit) == len(steps) == len(rows)
    forms = Counter()
    for job, r in by_job.items():
        d = audit[job]
        assert d['update'] < d['calc'] < r['get_line'] < r['setup_line'] < d['sbuild']
        assert d['sbuild'] < d['fetch'] < d['requires'] < d['begin']
        assert d['valid'] == d['requested'] == sum(d['forms'].values()) > 0
        forms.update(d['forms'])
    assert forms == dict(bare=2733, multiple=38, range=397)
    for result, key, expected in [(direct, 'april', (1, 24, 1)),
                                  (direct, 'repeated', (66, 363, 40)),
                                  (transfer, 'matched', (23, 391, 18))]:
        pairs = result[key]['per_pair']
        assert (len(pairs), sum(p['count'] for p in pairs),
                sum(p['ordered'] > 0 for p in pairs)) == expected
        assert len({tuple(p['jobs']) for p in pairs}) == len(pairs)
        for p in pairs:
            a, b = [by_job[j] for j in p['jobs']]
            assert a['source'] == b['source'] and a['reason'] != b['reason'] == 'xz'
            assert a['arch'] == b['arch'] and p['count'] >= p['ordered'] >= 0
            values = []
            for job in p['jobs']:
                _, _, name, version, get, setup = result['examples'][str(job)][p['first']]
                assert audit[job]['requires'] < get < setup < audit[job]['begin']
                values.append((name, version))
            assert values[0] == values[1]
    groups = defaultdict(Counter)
    assert all(p['prior']['former'] and not p['prior']['current'] for p in new)
    for r in transfer['records']:
        v = r['arms']
        assert v['history'] == 'sound' and v['no_history'] == 'unknown'
        assert v['combined'] == v['strict'] == v['product'] in ('sound', 'xz')
        groups[r['source'], v['history'], v['product']][r['reason']] += 1
    assert len(groups) == 23 and all(c == dict(sound=1, xz=1) for c in groups.values())
    assert sum(max(c.values()) for c in groups.values()) == 23
    assert sum(r['arms']['combined'] == r['reason'] for r in transfer['records']) == 23
    contrast = load('contrast304')
    for key, group, counts in [('event', rows[:34], (28, 17)), ('sound', rows[46:169], (81, 82)),
                               ('other', rows[169:], (46, 46))]:
        rec = contrast[key]
        dates = defaultdict(Counter)
        cases = {c['notice']: c for c in rec['cases']}
        selected = [r for r in group if r['dispatch'] >= '2024-03-30']
        assert len(selected) == len(cases) == len(rec['cases'])
        hits = 0
        for r in selected:
            c = cases[r['notice']]
            assert c['xz'] == (r['reason'] == 'xz')
            assert c['flagged'] == (c['version'] in ('5.6.0-0.1', '5.6.0-0.2'))
            dates[c['day']][c['xz']] += 1
            hits += c['xz'] == c['flagged']
        assert (hits, sum(max(c.values()) for c in dates.values())) == counts
        assert counts == (rec['hits'], rec['calendar_ceiling'])
    print('215 jobs, 3168 requests, 90 pairs, binary-feature ceiling 23/46')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Run without -O')
    main()
