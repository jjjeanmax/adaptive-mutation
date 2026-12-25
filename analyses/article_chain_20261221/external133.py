"""Audit only metadata of the pinned public bulletins. No network or message content."""
from collections import Counter
from datetime import date
from hashlib import sha256
import json
from pathlib import Path
import sys


SOURCES = {
    'incidents': ('https://uncertainfutures.org/safety/data/incidents.json',
                  'f28c7f73c8c90f480143bc7a8805035d501fdc068f30b65706aed6006cfea4e6'),
    'schema': ('https://uncertainfutures.org/safety/data/incident.schema.json',
               '86745397ea8bd9d7bdcd703159078891a8bc55462605bb624f05bda6c682f8b1'),
    'hasi': ('https://hispanicaisafety.org/reports/ai-incident-record/incidents.json',
             'c874923c27db0716e22bedc3ad000667e763fee60b4a980cda3d5b2959ee74b5'),
}


def precision(stamp):
    """Distinguish a publication's event date from a measured execution interval."""
    if stamp == 'unstated':
        return 'unstated'
    parts = stamp.split('/')
    if len(parts) not in (1, 2) or len(set(map(len, parts))) != 1:
        raise ValueError('Ambiguous date precision')
    unit = {7: 'month', 10: 'day'}.get(len(parts[0]))
    if unit is None or parts[0] > parts[-1]:
        raise ValueError('Bad date or reversed range')
    for s in parts:
        value = s + '-01' if unit == 'month' else s
        if date.fromisoformat(value).isoformat() != value:
            raise ValueError('Unexpected date')
    return unit + ('_range' if len(parts) == 2 else '')


def summary(rows, other):
    urls = Counter(row['primary']['url'] for row in rows)
    return dict(records=len(rows), source_urls=len(urls),
                same_url_pairs=sum(n*(n-1)//2 for n in urls.values()),
                max_per_url=max(urls.values(), default=0),
                urls_in_hasi=len(set(urls) & other),
                records_with_url_in_hasi=sum(n for url, n in urls.items() if url in other),
                setting=Counter(x['setting'] for x in rows),
                harm=Counter(x['harm_status'] for x in rows),
                reporter_type=Counter(x['reporter_type'] for x in rows),
                precision=Counter(precision(x['date_event']) for x in rows))


def audit(incidents, schema, hasi):
    """Arguments are unmodified file bytes. Print no text, titles or individual URLs."""
    data, pins = {}, {}
    for key, raw in [('incidents', incidents), ('schema', schema), ('hasi', hasi)]:
        url, digest = SOURCES[key]
        if sha256(raw).hexdigest() != digest:
            raise ValueError('Different snapshot for '+key)
        pins[key] = dict(url=url, sha256=digest, bytes=len(raw))
        data[key] = json.loads(raw)
    definitions = data['schema']['$defs']
    rows = data['incidents']
    if len(set(r['id'] for r in rows)) != len(rows):
        raise ValueError('Repeated incident ID')
    current = []
    for row in rows:
        kind = 'withdrawn' if 'withdrawn' in row else 'record'
        spec = definitions[kind]
        if not set(spec['required']) <= row.keys() <= set(spec['properties']):
            raise ValueError('Unexpected top-level fields')
        if kind == 'record':
            current.append(row)
    other = [r for r in data['hasi']['records'] if r['classification'] == 'intrusion']
    links = {s['url'] for r in other for s in r['sources']}
    deployed = [r for r in current if r['setting'] == 'A1']
    scoped = [r for r in deployed if 'B5' in r['behaviour']]
    harm = [r for r in current if r['harm_status'] == 'C2']
    return dict(files=pins, total=len(rows), withdrawn=len(rows)-len(current),
                fields=Counter(k for r in current for k in r),
                primary_fields=Counter(k for r in current for k in r['primary']),
                event_pattern=definitions['record']['properties']['date_event']['pattern'],
                status=Counter(r['status'] for r in current),
                hasi_intrusions=len(other), hasi_source_urls=len(links),
                all_records=summary(current, links), deployment=summary(deployed, links),
                deployment_b5=summary(scoped, links), harm_c2=summary(harm, links),
                b5_first_in_deployment=sum(r['behaviour'][0]=='B5' for r in scoped),
                deployment_c2=sum(r['harm_status']=='C2' for r in deployed))


def render(result):
    return json.dumps(result, indent=2, sort_keys=True)+'\n'


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('external133.py incidents.json incident.schema.json hasi.json')
    result = audit(*(Path(p).read_bytes() for p in sys.argv[1:]))
    sys.stdout.write(render(result))
