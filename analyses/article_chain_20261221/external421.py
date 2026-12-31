"""Reproduce the aggregate retrospective BOALF comparison. No raw file or row output."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from urllib.request import urlopen


START = '2024-04-04T00:00:00Z'
STOP = '2024-04-07T00:00:00Z'
URL = ('https://data.elexon.co.uk/bmrs/api/v1/datasets/BOALF/stream?'
       'from=2024-04-04T00%3A00%3A00Z&to=2024-04-07T00%3A00%3A00Z')
SIZE = 8_863_775
DIGEST = '542687f166a8b1e973adf39bdf231d68fd4f237ecbda31feb933713fb70bc01a'
OUT = Path(__file__).with_suffix('.json')


def check(condition):
    if not condition:
        raise ValueError('BOALF snapshot or aggregate invariant changed')


def source():
    with urlopen(URL, timeout=90) as reply:
        data = reply.read(SIZE + 1)
    check(len(data) == SIZE and sha256(data).hexdigest() == DIGEST)
    return json.loads(data, parse_float=Decimal)


@dataclass(frozen=True)
class Plan:
    unit: int
    flag: bool
    start: int
    end: int
    profile: tuple


def second(t):
    stamp = datetime.fromisoformat(t)
    check(t.endswith('Z') and stamp.microsecond == 0)
    return int(stamp.timestamp())


def assemble(rows):
    units = {}
    alternate = defaultdict(set)
    grouped = defaultdict(list)
    for row in rows:
        check(row['dataset'] == 'BOALF' and row['amendmentFlag'] == 'ORI')
        check(type(row['soFlag']) is bool and row['nationalGridBmUnit'] and row['acceptanceNumber'] is not None)
        unit = units.setdefault(row['nationalGridBmUnit'], len(units))
        alternate[row['bmUnit']].add(unit)
        grouped[unit, row['acceptanceNumber']].append(
            (second(row['timeFrom']), second(row['timeTo']), row['levelFrom'],
             row['levelTo'], second(row['acceptanceTime']), row['soFlag']))
    # The second identifier is missing on some rows. Verify that even those
    # correspond to a single unit here and that the partition is unchanged.
    check(len(alternate) == len(units) and all(len(v) == 1 for v in alternate.values()))
    missing = sum(not x['bmUnit'] for x in rows)
    low, high = map(second, (START, STOP))
    omitted = Counter()
    plans = []
    for (unit, _), pieces in grouped.items():
        pieces.sort(key=lambda x: x[0])
        check(len({(p[4], p[5]) for p in pieces}) == 1)
        start, end = pieces[0][0], pieces[-1][1]
        accepted, flag = pieces[0][4:]
        check(all(s < e for s, e, *_ in pieces))
        if not (low <= accepted < high and low <= start < high and end <= high):
            omitted['window'] += 1
        elif any(a[1] != b[0] or a[3] != b[2] for a, b in zip(pieces, pieces[1:])):
            omitted['discontinuity'] += 1
        elif accepted >= start:
            omitted['not_strictly_before'] += 1
        else:
            profile = tuple((x, y, e - s) for s, e, x, y, _, _ in pieces)
            check(sum(p[2] for p in profile) == end - start)
            plans.append(Plan(unit, flag, start, end, profile))
    check(len(plans) + sum(omitted.values()) == len(grouped))
    return plans, dict(rows=len(rows), absent_secondary_code=missing,
                       source_units=len(units), acceptances=len(grouped),
                       omitted=omitted, retained=len(plans))


def maximum_matching(edges, n_right):
    """Disjoint pairs across opposite flags. Verify maximality by an equal vertex cover."""
    mate = {}

    def augment(i, seen):
        for j in edges[i]:
            if j in seen:
                continue
            seen.add(j)
            if j not in mate or augment(mate[j], seen):
                mate[j] = i
                return True
        return False

    for i in range(len(edges)):
        augment(i, set())
    check(len(set(mate.values())) == len(mate) <= min(len(edges), n_right))
    check(all(0 <= j < n_right and j in edges[i] for j, i in mate.items()))
    # Reachability from unmatched left vertices along alternating paths.
    left = set(range(len(edges))) - set(mate.values())
    stack = list(left)
    right = set()
    while stack:
        for j in edges[stack.pop()]:
            if j in right:
                continue
            right.add(j)
            check(j in mate)
            if mate[j] not in left:
                left.add(mate[j])
                stack.append(mate[j])
    check(all(i not in left or j in right for i, adj in enumerate(edges) for j in adj))
    check(len(edges) - len(left) + len(right) == len(mate))
    return len(mate)


def compare(plans):
    groups = defaultdict(lambda: ([], []))
    for p in plans:
        groups[p.unit, p.profile][int(p.flag)].append(p)
    total = Counter()
    mixed_units, matched_units = set(), set()
    for (unit, _), (a, b) in groups.items():
        if not a or not b:
            continue
        mixed_units.add(unit)
        total['mixed_groups'] += 1
        total['mixed_acceptances'] += len(a) + len(b)
        total['all_pairs'] += len(a) * len(b)
        total['disjoint_pairs'] += min(len(a), len(b))
        # Half-open planned intervals. No reuse of an acceptance within the matching.
        edges = [[j for j, y in enumerate(b) if x.end <= y.start or y.end <= x.start]
                 for x in a]
        total['separated_pairs'] += sum(map(len, edges))
        n = maximum_matching(edges, len(b))
        total['disjoint_separated_pairs'] += n
        if n:
            matched_units.add(unit)
    check(total['disjoint_separated_pairs'] <= total['disjoint_pairs'])
    check(total['separated_pairs'] <= total['all_pairs'])
    return dict(acceptances=len(plans), units=len({p.unit for p in plans}),
                flagged=sum(p.flag for p in plans), groups=len(groups),
                mixed_units=len(mixed_units), separated_units=len(matched_units),
                best_single=len(plans) - total['disjoint_pairs'], **total)


def verify_matching():
    # Exhaust every 3 x 3 graph against a separate enumeration of feasible assignments.
    for bits in product((False, True), repeat=9):
        graph = [[j for j in range(3) if bits[3 * i + j]] for i in range(3)]
        brute = max(len({j for j in picks if j is not None})
                    for picks in product(*([None] + adj for adj in graph)))
        check(maximum_matching(graph, 3) == brute)
    # Same unit and shape, two overlapping intervals and one touching their endpoint.
    example = [Plan(1, False, 0, 3, ((0, 1, 3),)), Plan(1, True, 1, 4, ((0, 1, 3),)),
               Plan(1, True, 3, 6, ((0, 1, 3),)), Plan(2, True, 3, 6, ((0, 1, 3),))]
    result = compare(example)
    check(result['all_pairs'] == 2 and result['separated_pairs'] == 1)
    check(result['disjoint_separated_pairs'] == 1 and result['separated_units'] == 1)


def run():
    verify_matching()
    plans, cohort = assemble(source())
    moving = [p for p in plans if any(x != y for x, y, _ in p.profile)]
    return dict(source=URL, sha256=DIGEST, bytes=SIZE, start_utc=START, stop_utc=STOP,
                scope='One archive, unit-level plans. Owner IDs, actual delivery and attack phases absent.',
                cohort=cohort, full=compare(plans), with_level_change=compare(moving))


if __name__ == '__main__':
    result = run()
    if OUT.exists():
        check(json.loads(OUT.read_bytes()) == result)
    else:
        with OUT.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write('\n')
    print(json.dumps(result, sort_keys=True))
