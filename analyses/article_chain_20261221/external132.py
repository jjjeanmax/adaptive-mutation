"""Aggregate two pinned public document registers offline. No task labels inferred."""
from collections import Counter
from datetime import date
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import sys


HASI = 'c874923c27db0716e22bedc3ad000667e763fee60b4a980cda3d5b2959ee74b5'
PP = '0f807b4bb1fdb410cd62468c9e462316cf5c1da401423d1ceb18b853f800a308'


def read(path, digest):
    raw = Path(path).read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError('Wrong source or different snapshot')
    return json.loads(raw), dict(sha256=digest, bytes=len(raw))


def urls(row):
    return {entry['url'] for entry in row['sources']}


def summary(rows):
    if len({row['id'] for row in rows}) != len(rows):
        raise ValueError('Repeated record')
    return dict(records=len(rows), source_references=sum(len(row['sources']) for row in rows),
                distinct_urls=len(set().union(*(urls(row) for row in rows))),
                field_counts=Counter(k for row in rows for k in row),
                source_field_counts=Counter(k for row in rows for s in row['sources'] for k in s))


def overlap(rows):
    """Dependency screen, not proof of duplicate events or statistical independence."""
    links = [urls(row) for row in rows]
    labels = list(range(len(rows)))
    campaign = reference = either = 0
    for i, j in combinations(range(len(rows)), 2):
        same = bool(rows[i].get('campaignId')) and rows[i]['campaignId'] == rows[j].get('campaignId')
        common = bool(links[i] & links[j])
        campaign += int(same)
        reference += int(common)
        if same or common:
            either += 1
            keep, replace = labels[i], labels[j]
            labels = [keep if v == replace else v for v in labels]
    sizes = Counter(labels)
    return dict(campaign_pairs=campaign, shared_url_pairs=reference, linked_pairs=either,
                components=len(sizes), component_sizes=sorted(sizes.values(), reverse=True))


def between(left, right):
    left_urls, right_urls = list(map(urls, left)), list(map(urls, right))
    matches = [(i,j) for i,a in enumerate(left_urls) for j,b in enumerate(right_urls) if a & b]
    return dict(hasi_records=len({i for i,_ in matches}),
                permission_records=len({j for _,j in matches}), pairs=len(matches),
                shared_urls=len(set().union(*left_urls) & set().union(*right_urls)))


def reporting_days(rows):
    """Include only an explicit calendar day or the stated last day, never a guess."""
    delays = []
    for row in rows:
        mode = row['datePrecision']
        if mode not in ('day','range','separate-dates'):
            continue
        end = row['occurred'] if mode == 'day' else row['occurredEnd']
        delays.append((date.fromisoformat(row['reported']) - date.fromisoformat(end)).days)
    return sorted(delays)


def audit(hasi_file, permission_file):
    h, hpin = read(hasi_file, HASI)
    p, ppin = read(permission_file, PP)
    a, b = h['records'], p['records']
    external = [x for x in a if x['classification'] == 'intrusion']
    realized = [x for x in b if x['incidentKind'] == 'realized']
    if any(len(x['date']) != 10 or date.fromisoformat(x['date']).isoformat() != x['date'] for x in b):
        raise ValueError('New date resolution')
    if not all(x['intendedTask'] and x['operator'] and x['outcome'] and x['campaignId']
               for x in external):
        raise ValueError('Missing descriptive information')
    return dict(
        hasi=dict(**hpin, reviewed=h['reviewed'], schema=h['schemaVersion'], **summary(a),
                  classification=Counter(x['classification'] for x in a),
                  intrusions=dict(**summary(external), **overlap(external),
                                  status=Counter(x['status'] for x in external),
                                  precision=Counter(x['datePrecision'] for x in external),
                                  campaigns=len({x['campaignId'] for x in external}),
                                  publication_gaps_days=reporting_days(external))),
        permission=dict(**ppin, snapshot=p['snapshotPublishedAt'], updated=p['updatedAt'],
                        **summary(b), kinds=Counter(x['incidentKind'] for x in b),
                        realized=dict(**summary(realized), **overlap(realized),
                                      evidence=Counter(x['sourceQuality'] for x in realized),
                                      operator=Counter(x['operator'] for x in realized))),
        cross_register=between(external,realized),
        combined=overlap(external+realized))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('external132.py HASI.json PERMISSION.json')
    print(json.dumps(audit(*sys.argv[1:]), ensure_ascii=True, indent=2, sort_keys=True))
