"""Count the available observational units in the public agent incident catalogue."""
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
from pathlib import Path
import json
import sys
from urllib.request import urlopen


REV = 'f9762071749ab016ce539eed8ded1d9c8363926e'
BASE = 'https://huggingface.co/datasets/doletskyisergey/autonomous-ai-agent-security-incidents-2026/raw/'+REV+'/'
PINS = {'Incident_Database':'33698e2ca4e71ff2b6e764daef8482f52b9b2e7081c7eb8b421ca0f688b62c96',
        'Evidence_Matrix':'0f6b699472d96fb7caeca3db581b9962a877bc372b742c38b681e35e4e33ae97',
        'Metrics':'ca59233fad9dbb578ab6c8a651b4b05dbe1c11d339c2498d530edb00a7e17b0b'}


def audit():
    tables = {}
    for group, pin in PINS.items():
        name = 'AI_Agent_'+group+'_2026.csv'
        with urlopen(BASE+name, timeout=30) as data:
            raw = data.read(6000000)
        if sha256(raw).hexdigest()!=pin:
            raise ValueError('different catalogue release')
        tables[group] = list(csv.DictReader(StringIO(raw.decode('utf-8-sig'))))
    incidents = tables['Incident_Database']
    return dict(revision=REV, url=BASE, sha256=PINS,
                columns={key:list(rows[0]) for key,rows in tables.items()},
                n={key:len(rows) for key,rows in tables.items()},
                unique_cards=len({r['incident_id'] for r in incidents}),
                designation=Counter(r['capability_or_incident'] for r in incidents),
                date_precision=Counter(r['date_precision'] for r in incidents),
                time_unknown_literal=sum(r['time_utc']=='TIME UNKNOWN' for r in incidents),
                time_unknown_prefix=sum(r['time_utc'].startswith('TIME UNKNOWN') for r in incidents),
                claim_source_counts=Counter(r['independent_source_count'] for r in tables['Evidence_Matrix']))


if __name__ == '__main__':
    report = audit()
    if sys.argv[1:]==['--verify']:
        if report!=json.loads(Path(__file__).with_suffix('.json').read_bytes()):
            raise ValueError('aggregate mismatch')
        print('public incident catalogue reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
