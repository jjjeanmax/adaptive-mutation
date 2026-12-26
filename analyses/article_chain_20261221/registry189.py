"""Recount a local Ully snapshot. No network, free text, or incident details in output."""
from argparse import ArgumentParser
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path


PIN = '3b2a4b5486dc2c010ae5b666184ca4c623f7872caae247100a2ee023ebe8ef48'
FIELDS = set('added attack_date attacker_countries attacker_suspected caveat date id '
             'key_case link role role_to sources summary supply_chain title victim_countries '
             'victim_regions victim_scope victims_more'.split())
SOURCE_FIELDS = {'date', 'name', 'url', 'language', 'iocs'}
PARKING = '2026-12-15-parking-sg-artex-parkvorgaenge'
MUSE = '2026-08-14-meta-muse-spark'
IRREGULAR = 'https://www.irregular.com/research/addressing-recent-incidents-ongoing-findings-and-path-forward'
ROLE_COUNTS = {
    ('augmented', None): (445, 174, 149, 122, 852),
    ('augmented', 'directed-autonomous'): (329, 108, 74, 147, 761),
    ('directed-autonomous', None): (475, 237, 115, 123, 689),
    ('fully-autonomous', None): (31, 8, 13, 10, 86),
}


def precision(value):
    if value is None:
        return 'absent'
    for label, fmt in [('month', '%Y-%m'), ('day', '%Y-%m-%d')]:
        try:
            if datetime.strptime(value, fmt).strftime(fmt) == value:
                return label
        except ValueError:
            continue
    raise ValueError('Unrecognized attack date')


def count(rows):
    dates = Counter(precision(r['attack_date']) for r in rows)
    urls = {s['url'] for r in rows for s in r['sources']}
    return len(rows), dates['absent'], dates['month'], dates['day'], len(urls)


def audit(snapshot):
    raw = snapshot.read_bytes()
    if sha256(raw).hexdigest() != PIN:
        raise ValueError('Different snapshot. Use the original release of 2026-12-24.')
    doc = json.loads(raw)
    rows = doc['incidents']
    if doc['as_of'] != '2026-12-24' or any(set(r) != FIELDS for r in rows):
        raise ValueError('Snapshot date or schema mismatch')
    if len({r['id'] for r in rows}) != len(rows):
        raise ValueError('Duplicate card')
    sources = [s for r in rows for s in r['sources']]
    if {k for s in sources for k in s} != SOURCE_FIELDS:
        raise ValueError('Unexpected source fields')
    groups = {}
    for r in rows:
        groups.setdefault((r['role'], r['role_to']), []).append(r)
    counts = {key: count(group) for key, group in groups.items()}
    if counts != ROLE_COUNTS or count(rows) != (1280, 527, 351, 402, 2328):
        raise ValueError('Unexpected role or date counts')
    references = {
        r['id']: [r['role'], r['attack_date']] for r in rows if r['id'] in (PARKING, MUSE)
    }
    linked = sum(any(s['url'] == IRREGULAR for s in r['sources']) for r in rows)
    if references != {PARKING: ['directed-autonomous', '2026-12-12'],
                      MUSE: ['fully-autonomous', '2026-07']} or linked != 5:
        raise ValueError('Case references differ')
    return dict(as_of=doc['as_of'], sha256=PIN, size=len(raw),
                fields=sorted(FIELDS), source_fields=sorted(SOURCE_FIELDS),
                columns=['cards', 'no_date', 'month_only', 'day', 'unique_urls'],
                groups=[dict(role=role, role_to=end, counts=counts[role, end])
                        for role, end in ROLE_COUNTS],
                overall=count(rows), source_entries=len(sources),
                irregular_cards=linked, cases=references)


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    print(json.dumps(audit(parser.parse_args().snapshot), indent=2))
