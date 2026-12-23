"""Offline bounds for two recorded roles, without task texts or raw identifiers."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
from itertools import combinations
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'cloud30'))
from role_limit import aws, frequency, read, require, solve

SAVED = HERE / 'counts.json'
TARGET = ('ssm.amazonaws.com', 'SendCommand')
ROLES = ('attacker', 'responder')
NODE = re.compile('i-[0-9a-f]{17}')
MODES = ('document', 'complete', 'single', 'multi')
WINDOWS = (0, 60, 300)


def project(row):
    """Only request-side fields. Never retain unknown receivers as identifiers."""
    p = row.get('requestParameters') or {}
    doc = p.get('documentName')
    raw = p.get('instanceIds')
    raw = raw if isinstance(raw, list) else []
    good = [k for k in raw if type(k) is str and NODE.fullmatch(k)]
    return (doc if type(doc) is str and doc else None,
            frozenset(good), bool(raw) and len(good) == len(raw))


def grouping(feature, mode):
    doc, nodes, complete = feature
    if not doc:
        return None
    if mode == 'document':
        return doc
    if not complete or (mode == 'single' and len(nodes) != 1) or (mode == 'multi' and len(nodes) < 2):
        return None
    return doc, nodes


def pair_info(gaps):
    return dict(pairs=len(gaps), smallest_gap_s=min(gaps, default=None),
                at_most=[sum(g <= t for g in gaps) for t in WINDOWS])


def compare(rows):
    out = {}
    for mode in MODES:
        groups = defaultdict(lambda: [[], []])
        for x, t, side in rows:
            key = grouping(x, mode)
            if key is not None:
                groups[key][side].append(t)
        counts = [(len(a), len(b)) for a, b in groups.values()]
        gaps = [abs(t-u) for a, b in groups.values() for t in a for u in b]
        out[mode] = dict(histogram=frequency(counts), cross=pair_info(gaps))

    # Intersections do not define equivalence classes. Count each pair once.
    for name in ('known_node', 'complete_intersection'):
        gap = [[], [], []]
        for ((doc, nodes, ok), t, i), ((doc2, nodes2, ok2), u, j) in combinations(rows, 2):
            if name == 'complete_intersection' and not (ok and ok2):
                continue
            if doc and doc == doc2 and nodes & nodes2:
                gap[i+j].append(abs(t-u))
        out[name] = [pair_info(g) for g in gap]
    return out


def linkage(row):
    response = row.get('responseElements') or {}
    parts = (row, row.get('requestParameters'), response, response.get('command'))
    # Presence only, with no free text or lookup outside the pinned file.
    def present(fields):
        return any(isinstance(p, dict) and any(p.get(f) for f in fields) for p in parts)
    return (present(('commandId', 'invocationId', 'jobId', 'executionId', 'taskId')),
            present(('executionStartDateTime', 'executionEndDateTime')),
            present(('deliveryTime',)))


def aggregate(rows):
    targets = [r for r in rows if (r['eventSource'], r['eventName']) == TARGET]
    stripped = [project(r) for r in targets]
    for r, f in zip(targets, stripped, strict=True):
        # Changing the label and current outcome must preserve every request key.
        changed = dict(r, label=ROLES[1-ROLES.index(r['label'])])
        if 'errorCode' in changed:
            del changed['errorCode']
        else:
            changed['errorCode'] = True
        require(project(changed) == f, 'response or role leakage')
    cohort = []
    for r, f in zip(targets, stripped, strict=True):
        stamp = r['eventTime']
        require(len(stamp) == 20 and stamp.endswith('Z'), 'not a UTC second')
        t = int(datetime.fromisoformat(stamp[:-1] + '+00:00').timestamp())
        cohort.append((f, t, ROLES.index(r['label'])))
    clean = [item for item, r in zip(cohort, targets, strict=True) if 'errorCode' not in r]
    return dict(digest=aws.SHA256, total=len(targets),
                no_document=sum(doc is None for doc, _, _ in stripped),
                partial_list=sum(bool(nodes) and not ok for _, nodes, ok in stripped),
                response=sum(bool(r.get('responseElements')) for r in targets),
                linkage=[sum(flags) for flags in zip(*map(linkage, targets))],
                all_linkage=[sum(flags) for flags in zip(*map(linkage, rows))],
                status_queries=sum((r['eventSource'], r['eventName']) ==
                                   ('ssm.amazonaws.com', 'GetCommandInvocation') for r in rows),
                full=compare(cohort), no_error=compare(clean))


def bound(histogram):
    n = sum((a+b)*m for a, b, m in histogram)
    missing = sum(min(a, b)*m for a, b, m in histogram)
    mixed = [[a, b, m] for a, b, m in histogram if a*b]
    return dict(total=n, best_correct=n-missing, mixed=mixed, disjoint_pairs=missing,
                constrained=solve(histogram) if mixed else None,
                mixed_constrained=solve(mixed) if mixed else None)


def check_pairs(p):
    require(len(p['at_most']) == len(WINDOWS)
            and all(type(k) is int and k >= 0 for k in [*p['at_most'], p['pairs']])
            and sorted(p['at_most']+[p['pairs']]) == p['at_most']+[p['pairs']], 'invalid counts')
    gap = p['smallest_gap_s']
    require((p['pairs'] == 0 and gap is None) or
            (p['pairs'] > 0 and type(gap) is int and gap >= 0 and
             all((gap <= t) == bool(n) for t, n in zip(WINDOWS, p['at_most']))), 'gap')


def report(saved):
    require(saved['digest'] == aws.SHA256 and saved['total'] == 453, 'source revision')
    require(len(saved['linkage']) == len(saved['all_linkage']) == 3 and
            all(type(x) is int and 0 <= x <= 453 for x in
                [saved['response'], saved['no_document'], saved['partial_list'], *saved['linkage']])
            and all(type(y) is int and x <= y <= sum(aws.COUNTS.values())
                    for x, y in zip(saved['linkage'], saved['all_linkage'])), 'record support')
    result = {}
    for name, total in [('full', 449), ('no_error', 448)]:
        summary = result[name] = {}
        block = saved[name]
        for mode in MODES:
            hist = block[mode]['histogram']
            require(all(len(row) == 3 and all(type(i) is int and i >= 0 for i in row) and row[2] > 0
                        and row[0]+row[1] > 0 for row in hist), 'frequency')
            summary[mode] = bound(hist)
            check_pairs(block[mode]['cross'])
            require(sum(a*b*m for a, b, m in hist) == block[mode]['cross']['pairs'],
                    'inconsistent cross-role pairs')
        require(summary['document']['total'] == total and
                summary['complete']['total'] == summary['single']['total']+summary['multi']['total']
                == total-saved['partial_list'], 'cohort totals')
        require(len(block['known_node']) == len(block['complete_intersection']) == 3, 'pair types')
        for p, q in zip(block['known_node'], block['complete_intersection'], strict=True):
            check_pairs(p)
            check_pairs(q)
            require(p['pairs'] >= q['pairs'] and all(i >= j for i, j in zip(p['at_most'], q['at_most'])),
                    'subset')
        require(block['complete_intersection'][1]['pairs'] >= block['complete']['cross']['pairs'],
                'exact pairs not covered')
    return result


def collect():
    rows = read(aws.URL, aws.SIZE, aws.SHA256)
    require(Counter(r['label'] for r in rows) == aws.COUNTS and
            len({r['eventID'] for r in rows}) == len(rows), 'unexpected sample')
    return aggregate(rows)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--live', action='store_true')
    saved = json.loads(SAVED.read_text(encoding='utf-8'))
    if cli.parse_args().live:
        require(saved == collect(), 'aggregate mismatch')
    print(json.dumps(dict(bounds=report(saved), counts=saved)))
