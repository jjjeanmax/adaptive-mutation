"""Independent per-courier check of the six primary candidate sets in PLAN.md.

This research was supported by data provided by Meituan.
Only the digest leaves this process. No event or identifier is exported.
"""
import argparse
from bisect import bisect_left
from collections import defaultdict
import csv
import hashlib
import io
from pathlib import Path
import zipfile


SOURCE = '38b51431a12dd7e73deb4fc750b1275067fbc29cfce2c4b4492339738c988ce2'
TABLE = 'all_waybill_info_meituan_0322.csv'
FIELDS = ('dispatch_time', 'grab_time', 'fetch_time', 'poi_id', 'waybill_id')


def _read(path):
    couriers = defaultdict(list)
    with Path(path).open('rb') as raw:
        if hashlib.file_digest(raw, 'sha256').hexdigest() != SOURCE:
            raise ValueError('wrong Meituan source archive')
        raw.seek(0)
        with zipfile.ZipFile(raw) as z, z.open(TABLE) as data:
            records = csv.reader(io.TextIOWrapper(data, encoding='utf-8', newline=''))
            names = next(records)
            actor = names.index('courier_id')
            columns = [names.index(name) for name in FIELDS]
            for row in records:
                couriers[int(row[actor])].append(tuple(int(row[i]) for i in columns))
    return couriers


def _prefix(rows, t):
    """Project just the open assignments and visible acceptance times."""
    start = bisect_left(rows, (max(1, t - 3600),))
    stop = bisect_left(rows, (t,))
    for dispatched, accepted, closed, site, attempt in rows[start:stop]:
        if 0 < closed < t:
            continue
        yield dispatched, accepted if dispatched <= accepted < t else None, site, attempt


def _tied(rows, column, extreme):
    if not rows:
        return []
    stamp = extreme(row[column] for row in rows)
    return [row[-1] for row in rows if row[column] == stamp]


def _choices(prefix, site):
    here = [row for row in prefix if row[2] == site]
    taken = [row for row in here if row[1] is not None]
    return (_tied(prefix, 0, max), _tied(here, 0, max),
            _tied(taken, 1, max), _tied(taken, 0, min),
            [row[-1] for row in here], [row[-1] for row in taken])


def digest(path):
    couriers = _read(path)
    lines = {}
    while couriers:
        _, rows = couriers.popitem()
        rows.sort()
        for _, _, t, site, truth in rows:
            if t > 0:
                choices = _choices(list(_prefix(rows, t)), site)
                if truth in lines:
                    raise ValueError('duplicate fetch identifier')
                line = [truth] + [sorted(choice) for choice in choices]
                lines[truth] = (str(line) + '\n').encode('ascii')
    if not lines:
        raise ValueError('no fetches')
    result = hashlib.sha256()
    for attempt in sorted(lines):
        result.update(lines[attempt])
    return result.hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    print(digest(parser.parse_args().archive))
