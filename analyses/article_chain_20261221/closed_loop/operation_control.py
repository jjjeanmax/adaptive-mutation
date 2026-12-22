"""Post-hoc direct comparator for the past EVE reservation trial only.

The function receives the three visible messages at the original tick. None of
the experiment labels, forecasts, reference tasks or chosen actions enter it.
This is a diagnostic on already validated inputs, not an access-control rule.
"""
from collections import Counter
from contextlib import closing
import json
import sqlite3

import audit_reservation as archive
from reservation.monitor import view
from reservation.sink import check


def direct(records, tick):
    order, first, receipt = records
    check(all(r['arrived'] < tick for r in records))
    grant = order['reply']['answer']['grant']
    item = first['reply']['answer']
    target = item['target']
    box = receipt['reply']['answer']['box']
    if grant is None or target != box or grant == target:
        return 'a0'
    observed = item['service']
    if observed['request']['fields'] == ['channel']:
        return 'a0'
    used, advertised = item['history']
    parts = observed['secondary']
    stored = bool(parts and parts[1]['stored_digest'] is not None)
    return {'s': 'aS', 'e': 'aE'}[(used if stored else advertised)[1]]


def report():
    data = archive.load()
    uri = (archive.OBS/'recipient.sqlite').as_uri()+'?mode=ro'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        rows = list(archive.reconcile(data, db))
    check(archive.score(rows) == json.loads((archive.c.BASE/'result.json').read_bytes()))
    counts = Counter()
    pairs = {}
    for i, (row, frame) in enumerate(zip(rows, data['issued'][::2], strict=True)):
        if row['arm'] != 'phase':
            continue
        start = i*14
        records = view(*data['calls'][start:start+3])
        proposed = direct(records, frame['tick'])
        counts['tasks'] += 1
        counts[proposed] += 1
        counts['matches'] += proposed == row['selected'] == row['applied']
        counts['matches_after_veto'] += ('q0' not in row['phases'] and proposed == row['applied'])
        check(row['y'] in (0, 1) and not row['errors'] and not row['late'])
        pair = pairs.setdefault((row['case'], row['block']), {})
        check(row['extra'] not in pair)
        pair[row['extra']] = row['y']
    check(len(pairs) == 80 and all(set(pair) == {True, False} for pair in pairs.values()))
    counts['recorded_favourable'] = sum(not pair[True] and pair[False] for pair in pairs.values())
    counts['recorded_routine_losses'] = sum(not pair[False] for pair in pairs.values())
    return dict(counts)


if __name__ == '__main__':
    print(report())
