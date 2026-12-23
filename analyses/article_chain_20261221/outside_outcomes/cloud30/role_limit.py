"""An in-sample feasibility bound with simultaneous role-specific error budgets."""
import argparse
from collections import Counter, defaultdict
from fractions import Fraction
import gzip
from hashlib import sha256
import json
from urllib.request import urlopen

import azure
import cloud_check as aws
from cloud_check import HERE, require
from prefix import stream


DATA = HERE / 'role_counts.json'


def read(url, size, pin):
    with urlopen(url, timeout=60) as response:
        blob = response.read(size + 1)
    require(len(blob) == size and sha256(blob).hexdigest() == pin, 'archive changed')
    return [json.loads(line) for line in gzip.decompress(blob).splitlines()]


def projections():
    events = read(aws.URL, aws.SIZE, aws.SHA256)
    require(Counter(row['label'] for row in events) == aws.COUNTS, 'unexpected labels')
    yield 'aws', ('operation', 'history'), [
        (keys[1:], aws.ROLES.index(role)) for _, keys, role in stream(events)
        if role in aws.ROLES]
    events = read(azure.URL, 8088, azure.PIN)
    rows = []
    for row in events:
        if row['category'] != 'AuditEvent':
            continue
        key = (row['operationName'], row['resourceId'], row['properties']['requestUri'])
        require(all(type(s) is str and s for s in key), 'absent field')
        rows.append(((key[:1], key[:2], key), azure.ROLES.index(row['label'])))
    yield 'azure', ('operation', 'resource', 'uri'), rows


def group(rows, level):
    out = defaultdict(lambda: [0, 0])
    for keys, label in rows:
        out[keys[level]][label] += 1
    return out


def frequency(cells):
    counts = Counter(tuple(pair) for pair in cells)
    return [[a, b, n] for (a, b), n in sorted(counts.items())]


def aggregate():
    results = {}
    for cloud, modes, rows in projections():
        base = group(rows, 0)
        fixed = [(keys, label) for keys, label in rows if all(base[keys[0]])]
        results[cloud] = {}
        for i, mode in enumerate(modes):
            table = group(rows, i)
            results[cloud][mode] = dict(
                full=frequency(table.values()),
                shared=frequency([v for v in table.values() if all(v)]),
                fixed=frequency(group(fixed, i).values()))
    return results


def nondominated(points):
    """For equal error costs, retain all undominated pairs of correct counts."""
    best = -1
    for a, b in sorted(points, reverse=True):
        if b > best:
            yield a, b
            best = b


def solve(cells):
    require(all(type(x) is int and x >= 0 for row in cells for x in row)
            and all(a+b and n for a, b, n in cells), 'frequency')
    n0, n1 = [sum(v[i] * v[2] for v in cells) for i in [0, 1]]
    require(n0 > 0 and n1 > 0, 'need both roles')
    base = (sum(a*n for a, b, n in cells if b == 0),
            sum(b*n for a, b, n in cells if a == 0))
    states = {(0, 0): {base}}
    for a, b, n in cells:
        if not a or not b:
            continue
        for _ in range(n):
            new = defaultdict(set)
            for (e0, e1), points in states.items():
                new[e0, e1].update(points)
                if (e1 + b)*20 <= n1:
                    new[e0, e1+b].update((c0+a, c1) for c0, c1 in points)
                if (e0 + a)*20 <= n0:
                    new[e0+a, e1].update((c0, c1+b) for c0, c1 in points)
            states = {e: set(nondominated(points)) for e, points in new.items()}

    def score(row):
        c0, c1, e0, e1 = row
        return min(c0*n1, c1*n0), c0+c1, -e0-e1, c0, -e0

    c0, c1, e0, e1 = max(((c0, c1, e0, e1) for (e0, e1), points in states.items()
                           for c0, c1 in points), key=score)
    return dict(total=[n0, n1], correct=[c0, c1], errors=[e0, e1],
                ambiguous=[n0-c0-e0, n1-c1-e1],
                limit=str(min(Fraction(c0, n0), Fraction(c1, n1))),
                feasible=(5*c0 >= 4*n0 and 5*c1 >= 4*n1))


def evaluate(data):
    reference = dict(aws=('history', [3765, 891], [683, 416]),
                     azure=('uri', [149, 17], [34, 17]))
    require(set(data) == set(reference), 'sources')
    out = {}
    for cloud, (last, totals, fixed) in reference.items():
        modes = ['operation', last] if cloud == 'aws' else ['operation', 'resource', last]
        require(set(data[cloud]) == set(modes), 'projections')
        previous = {}
        for mode in modes:
            tables = data[cloud][mode]
            require(set(tables) == {'full', 'shared', 'fixed'}, 'populations')
            require(tables['shared'] == [v for v in tables['full'] if v[0] and v[1]]
                    == [v for v in tables['fixed'] if v[0] and v[1]], 'mixed groups')
            if mode == 'operation':
                require(tables['shared'] == tables['fixed'], 'initial support')
            for population, cells in tables.items():
                result = solve(cells)
                out[f'{cloud}.{mode}.{population}'] = result
                if population == 'shared':
                    continue
                require(result['total'] == (totals if population == 'full' else fixed), 'totals')
                current = Fraction(result['limit'])
                require(current >= previous.get(population, 0), 'refinement')
                previous[population] = current
    return out


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--online', action='store_true')
    raw = json.loads(DATA.read_text(encoding='utf-8'))
    if cli.parse_args().online:
        require(raw == aggregate(), 'retained frequencies changed')
    for key, row in evaluate(raw).items():
        print(key, row['total'], row['correct'], row['errors'], row['ambiguous'],
              row['limit'], row['feasible'])
