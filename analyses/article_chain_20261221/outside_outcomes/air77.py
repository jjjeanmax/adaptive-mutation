"""Reproduce the metadata-only AIR screen. Input stays with its publisher."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from urllib.request import urlopen


URL = 'https://air.enkryptai.com/data/incidents.json'
PIN = '44e589d639d7f25080558723a6ed8edfba6918bcf4379b8d0f3a6b26d40654da'
FILTERS = [('impact_realized', True), ('autonomy_level', 'fully_autonomous'),
           ('agency', 'agent_acted'), ('ai_entity', 'generative'),
           ('class', 'in_the_wild'), ('agency_debatable', False)]


def screen(blob):
    if hashlib.sha256(blob).hexdigest() != PIN:
        raise ValueError('AIR changed. Use the original 2026-12-21 snapshot. Do not mix editions.')
    dataset = json.loads(blob)
    rows = dataset['incidents']
    if len({r['public_id'] for r in rows}) != len(rows):
        raise ValueError('duplicate records')
    fields = sorted(set().union(*(row.keys() for row in rows)))
    sizes = [len(rows)]
    for name, value in FILTERS:
        rows = [r for r in rows if r[name] == value]
        sizes.append(len(rows))
    dates = Counter(len(r.get('date_occurred') or '') for r in rows)
    if sizes != [664, 272, 87, 85, 48, 27, 19] or dates != {0:6, 7:2, 10:11} or len(fields) != 57:
        raise ValueError('unexpected aggregate')
    return dict(generated=dataset['meta']['generated'], filters=FILTERS,
                sizes=sizes, date_lengths=dates, fields=fields,
                selected_ids=sorted(r['public_id'] for r in rows))


if __name__ == '__main__':
    if len(sys.argv) == 1:
        with urlopen(URL, timeout=30) as f:
            data = f.read(48_000_000)
    else:
        data = Path(sys.argv[1]).read_bytes()
    print(json.dumps(screen(data), indent=2, sort_keys=True))
