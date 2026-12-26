"""Audit only the schema and date coverage of the pinned, public two-column CSV."""
from collections import Counter
import csv
from datetime import date
from hashlib import sha256
from pathlib import Path
import sys

URL = 'https://center-for-threat-informed-defense.github.io/sightings_ecosystem/sightings_v2_public.csv'
SHA = 'a2e9c1631684c3185735a323cf0a737d83fc385f1e7aeff823fee69763bb2641'


def verify(path):
    if sha256(path.read_bytes()).hexdigest()!=SHA:
        raise ValueError('different CTID file')
    with path.open(encoding='utf-8-sig',newline='') as f:
        reader = csv.reader(f)
        fields = next(reader)
        if fields!=['tid','sighting_date']:
            raise ValueError('different columns')
        days = Counter(d for _,d in reader)
    out = Counter(before=0,within=0,after=0)
    for d,count in days.items():
        if date.fromisoformat(d).isoformat()!=d:
            raise ValueError('not an ISO calendar date')
        out['before' if d<'2021-08-01' else 'after' if d>'2023-09-30' else 'within'] += count
    return dict(fields=fields,dates=len(days),rows=sum(days.values()),**out)


if __name__=='__main__':
    print(verify(Path(sys.argv[1])))
