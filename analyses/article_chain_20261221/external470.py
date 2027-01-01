"""Aggregate four timing fields in public Sophos investigations, in RAM only."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import io
from itertools import product
import json
import re
from urllib.request import urlopen


REV = 'ddbbbab3bb2708bd9fbdd1b5142731315f882b24'
HASH = {
    '2501': 'dc6bb0b00ad8553a4df39124a660b7630c4e68fa56c4035565c992860e28b53a',
    '2026': '5ed326bc4244a9fbc5f9c853f57599334654eb218800b028553f00ea026d4b05',
}
KEYS = ('start_of_attack (soa)', 't2ad_utc_short', 'attack_detected (attdet)',
        'date_of_exfil_short', 'soa:t2ad_delta [sec]', 't2ad:attdet_delta [sec]',
        'soa-exfil-delta [sec]', 'exfil-attdet-delta [sec]', 'data_exfil')
# Vertices 0,1,2,3 stand for S,A,D,E. Vertex 4 is the calendar origin.
EDGES = ((0, 1), (1, 2), (0, 3), (3, 2))


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate, source, or time constraint')


def times(year):
    url = f'https://raw.githubusercontent.com/sophoslabs/Active_Adversary_Report/{REV}/sophos-aar{year}-github-share.csv'
    with urlopen(url, timeout=30) as f:
        data = f.read(3_000_000)
    check(hashlib.sha256(data).hexdigest() == HASH[year])
    reader = csv.DictReader(io.StringIO(data.decode('utf-8-sig' if year == '2501' else 'latin1'), newline=''))
    check(len(set(reader.fieldnames)) == len(reader.fieldnames) and set(KEYS) <= set(reader.fieldnames))
    for row in reader:
        check(None not in row and all(row[k] is not None for k in KEYS))
        yield tuple(row[k].strip() for k in KEYS)


@lru_cache(None)
def calendar(month):
    start = datetime.strptime(month, '%Y-%m')
    end = datetime(start.year + int(start.month == 12), 1 + start.month % 12, 1)
    return int(start.replace(tzinfo=timezone.utc).timestamp()), int(end.replace(tzinfo=timezone.utc).timestamp()) - 1


def bounds(months, differences, tol, neither_early=False):
    # m[i][j] bounds t[j]-t[i] from above. No fixed A,D,E order.
    m = [[0 if i == j else float('inf') for j in range(5)] for i in range(5)]
    for i, month in enumerate(months):
        if month:
            low, high = calendar(month)
            m[4][i], m[i][4] = high, -low
    for (i, j), delta in zip(EDGES, differences):
        if delta is not None:
            m[i][j], m[j][i] = delta + tol, -delta + tol
    for i in (1, 2, 3):
        m[i][0] = min(m[i][0], 0)  # S <= A, D, E
    if neither_early:
        for i in (1, 2):
            if months[i]:
                m[i][3] = min(m[i][3], 0)  # E <= recorded A, D
    for k in range(5):
        for i in range(5):
            for j in range(5):
                m[i][j] = min(m[i][j], m[i][k] + m[k][j])
    if any(m[k][k] < 0 for k in range(5)):
        return None
    return -m[3][1], m[1][3], -m[3][2], m[2][3]  # E-A and E-D


def enumeration(months, differences, tol):
    # Independent check on complete rows by enumerating the three offsets from S.
    def around(x):
        return range(x - tol, x + tol + 1)

    sa, ad, se, ed = differences
    feasible = []
    for a, delay, e in product(around(sa), around(ad), around(se)):
        d = a + delay
        if min(a, d, e) < 0 or abs(d - e - ed) > tol:
            continue
        limits = [(lo - offset, hi - offset)
                  for (lo, hi), offset in zip(map(calendar, months), (0, a, d, e))]
        if max(x for x, _ in limits) <= min(y for _, y in limits):
            feasible.append((e - a, e - d))
    if feasible:
        ea, ed = zip(*feasible)
        return min(ea), max(ea), min(ed), max(ed)
    return None


def audit(rows, tol):
    c = Counter(rows=len(rows))
    for row in rows:
        months = row[:4]
        if row[-1] != 'Yes':
            continue
        c['confirmed'] += 1
        if not months[1]:
            check(not row[4] and not row[5])
        else:
            c['A'] += 1
        if any('|' in x for x in row[:8]):
            check(months[1])
            c['multiple'] += 1
            continue
        check(all(not x or re.fullmatch(r'-?\d+', x) for x in row[4:8]))
        diff = tuple(int(x) if x else None for x in row[4:8])
        result = bounds(months, diff, tol)
        complete = all(months) and None not in diff
        if complete:
            c['complete'] += 1
            sa, ad, se, ed = diff
            c['cycle_equal'] += int(sa + ad == se + ed)
            check(result == enumeration(months, diff, tol))
        if result is None:
            check(months[1])
            c['inconsistent'] += 1
            continue
        c['complete_consistent'] += int(complete)
        earliest, latest, first_ed, last_ed = result
        both_late = (not months[1] or latest <= 0) and (not months[2] or last_ed <= 0)
        must_be_early = bounds(months, diff, tol, neither_early=True) is None
        check(not (both_late and must_be_early))
        c['combined_lower'] += int(must_be_early)
        c['both_late_or_absent'] += int(both_late)
        c['D_without_A'] += int(first_ed > 0 and bool(months[2]) and (not months[1] or latest <= 0))
        if not months[1]:
            continue
        c['A_before_E'] += int(earliest > 0)
        c['E_before_A'] += int(latest < 0)
        c['A_E_D'] += int(earliest > 0 and last_ed < 0)
        c['A_E_D_over_hour'] += int(earliest > 3600 and last_ed < 0)
        check(latest != 0)  # No tie-only upper endpoint in this snapshot
        c['unknown'] += int(earliest <= 0 < latest)
    check(c['A'] == sum(c[k] for k in ('multiple', 'inconsistent', 'A_before_E', 'E_before_A', 'unknown')))
    c['upper'] = c['A'] - c['E_before_A']
    c['combined_upper'] = c['confirmed'] - c['both_late_or_absent']
    return c


FIELDS = ('rows', 'confirmed', 'A', 'complete', 'cycle_equal', 'complete_consistent',
          'inconsistent', 'multiple', 'unknown', 'A_before_E', 'E_before_A', 'A_E_D',
          'A_E_D_over_hour', 'upper', 'combined_lower', 'combined_upper',
          'D_without_A', 'both_late_or_absent')
EXPECTED = {
    ('2501', 0): (413, 111, 86, 55, 21, 21, 34, 0, 27, 23, 2, 15, 11, 84, 27, 95, 4, 16),
    ('2501', 1): (413, 111, 86, 55, 21, 50, 5, 0, 27, 49, 5, 28, 21, 81, 54, 93, 5, 18),
    ('2026', 0): (661, 197, 140, 111, 103, 99, 13, 2, 18, 97, 10, 61, 53, 130, 110, 162, 13, 35),
    ('2026', 1): (661, 197, 140, 111, 103, 107, 5, 2, 18, 105, 10, 65, 54, 130, 118, 162, 13, 35),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true', help='also validate the published counts')
    args = parser.parse_args()
    same = ('2025-01',) * 4
    check(bounds(same, (1, 4, 3, 2), 0) == (2, 2, -2, -2))
    check(bounds(same, (1, 4, 3, 2), 0, neither_early=True) is None)
    check(bounds(same, (4, 1, 3, 2), 0, neither_early=True) is not None)
    check(bounds(same, (1, 4, 3, 1), 0) is None)
    check(bounds(same, (1, 4, 3, 1), 1) == enumeration(same, (1, 4, 3, 1), 1))
    check(bounds(same, (4, None, 2, None), 0)[:2] == (-2, -2))
    check(bounds(same, (None,) * 4, 0)[0] < 0 < bounds(same, (None,) * 4, 0)[1])
    check(bounds(same, (-2, 3, 1, 0), 0) is None)
    check(bounds(same[:3] + ('2025-02',), (1, 4, 3, 2), 0) is None)
    for year in HASH:
        rows = list(times(year))
        for tol in (0, 1):
            counts = audit(rows, tol)
            if args.verify:
                check(tuple(counts[k] for k in FIELDS) == EXPECTED[year, tol])
            print(json.dumps({'release': year, 'tol_seconds': tol, **{k: counts[k] for k in FIELDS}}))


if __name__ == '__main__':
    main()
