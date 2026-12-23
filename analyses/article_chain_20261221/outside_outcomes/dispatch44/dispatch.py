"""Retrospective event-role diagnostic. No raw fields or predictions leave memory."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'transfer42'))
from replay import URL, SHA, TARGET, read, aws, deduplicate, require

SAVED = HERE / 'counts.json'
WINDOWS = (60, 300, 3600)
POPULATIONS = ('all', 'first11', 'next5', 'temporary', 'matched')
NODE = re.compile(r'i-[0-9a-f]{17}')
DISPATCH = ('ssm.amazonaws.com', 'SendCommand')
ISSUE = ('sts.amazonaws.com', 'AssumeRole')
NO_LINK, NONE, ONE, SEVERAL = range(4)
BOTH = 2


def second(row):
    t = row['eventTime']
    require(t.endswith('Z') and len(t) == 20, 'expected UTC second')
    return int(datetime.fromisoformat(t[:-1] + '+00:00').timestamp())


def operation(row):
    return row['eventSource'], row['eventName']


def role(row):
    return (row.get('userIdentity') or {}).get('type') == 'AssumedRole'


def node(row):
    if role(row):
        uid = row['userIdentity']
        _, slash, name = (uid.get('arn') or '').rpartition('/')
        _, colon, suffix = (uid.get('principalId') or '').partition(':')
        if slash and colon and name == suffix and NODE.fullmatch(name):
            return name
    return None


def dispatches(rows):
    for row in rows:
        if operation(row) == DISPATCH and 'errorCode' not in row:
            raw = (row.get('requestParameters') or {}).get('instanceIds')
            if isinstance(raw, list):
                # Multiple mentions within a single dispatch count once.
                yield second(row), {k for k in raw if type(k) is str and NODE.fullmatch(k)}


def observe(rows, indexed=True):
    sent = list(dispatches(rows))
    by_node = defaultdict(list)
    if indexed:
        for t, nodes in sent:
            for n in nodes:
                by_node[n].append(t)
        for times in by_node.values():
            times.sort()

    for row in rows:
        if operation(row) != TARGET:
            continue
        t, n = second(row), node(row)
        if n is None:
            yield (NO_LINK,) * len(WINDOWS), False
        elif indexed:
            times = by_node[n]
            end = bisect_left(times, t)
            yield (tuple(min(SEVERAL, NONE + end - bisect_left(times, t-w))
                         for w in WINDOWS), end < len(times) and times[end] == t)
        else:
            deltas = [t-u for u, nodes in sent if n in nodes]
            yield (tuple(NONE + min(2, sum(0 < d <= w for d in deltas))
                         for w in WINDOWS), 0 in deltas)


def comparison_key(row):
    # Recreate the actor43 stratum after prediction. Missing differs from null.
    def take(source, fields):
        return tuple((f in source, json.dumps(source.get(f), sort_keys=True)) for f in fields)
    return (operation(row), take(row.get('userIdentity') or {}, ('type', 'accountId', 'principalId')),
            take(row, ('awsRegion', 'sourceIPAddress', 'userAgent', 'requestParameters')))


def patterns(rows):
    features = list(observe(rows))
    require(features == list(observe(rows, indexed=False)), 'time index disagreement')
    flip = {k: aws.ROLES[1-i] for i, k in enumerate(aws.ROLES)}
    inverted = [dict(r, label=flip.get(r['label'], r['label'])) for r in rows]
    require(features == list(observe(inverted)), 'label dependence')
    targets = [r for r in rows if operation(r) == TARGET]
    cut = (min(map(second, rows)) // 86400 + 11) * 86400
    shared = set.intersection(*[
        {comparison_key(r) for r in targets if r['label'] == y} for y in aws.ROLES])
    bins = Counter()
    for r, (levels, simultaneous) in zip(targets, features, strict=True):
        if r['label'] in aws.ROLES:
            bins[aws.ROLES.index(r['label']), int(second(r) >= cut), int(role(r)),
                 int(comparison_key(r) in shared), *levels, int(simultaneous)] += 1
    return [[*k, n] for k, n in sorted(bins.items())]


def predictions(level):
    if level == NO_LINK:
        return BOTH, BOTH, BOTH
    return (int(level == NONE), 0 if level >= ONE else BOTH, 0 if level == ONE else BOTH)


def passes(counts):
    n = sum(counts)
    return bool(n and 5*counts[0] >= 4*n and 20*counts[1] <= n)


def evaluate(pattern, population, window):
    k = WINDOWS.index(window)
    groups = [[0]*5 for _ in aws.ROLES]
    scores = {name: [[0]*3 for _ in aws.ROLES] for name in ('binary', 'signal', 'single')}
    for y, late, temporary, matched, *levels, same, n in pattern:
        require(all(type(v) is int and v in (0, 1) for v in (y, late, temporary, matched, same))
                and type(n) is int and n > 0 and len(levels) == len(WINDOWS)
                and all(type(v) is int and v in range(4) for v in levels)
                and levels == sorted(levels)
                and ((levels[0] == 0 and not same and not levels[-1])
                     or (levels[0] > 0 and temporary)), 'bad pattern')
        if not (True, not late, late, temporary, matched)[POPULATIONS.index(population)]:
            continue
        level = levels[k]
        groups[y][level] += n
        groups[y][-1] += n * same
        for counts, pred in zip(scores.values(), predictions(level), strict=True):
            counts[y][BOTH if pred == BOTH else int(pred != y)] += n
    return dict(counts=groups, scores=scores,
                passing=[key for key, counts in scores.items() if all(map(passes, counts))])


def chronology(rows):
    # Follow-up audit only. Never consulted by observe() or predictions().
    sent = list(dispatches(rows))
    result = []
    for y in aws.ROLES:
        gaps = [[second(r)-s for s, nodes in sent if node(r) in nodes]
                for r in rows if operation(r) == TARGET and r['label'] == y and node(r)]
        result.append(dict(linkable=len(gaps), anywhere=sum(map(bool, gaps)),
                           earlier=sum(any(d > 0 for d in ds) for ds in gaps),
                           later=sum(any(d < 0 for d in ds) for ds in gaps),
                           later_only=sum(bool(ds) and max(ds) < 0 for ds in gaps),
                           closest_prior_s=min((d for ds in gaps for d in ds if d > 0), default=None)))
    return dict(sends=len(sent), by_role=result)


def triple(row, issue):
    if issue:
        b = row.get('responseElements') or {}
        return ((b.get('assumedRoleUser') or {}).get('assumedRoleId'), row['eventTime'],
                (b.get('credentials') or {}).get('accessKeyId'))
    b = row.get('userIdentity') or {}
    ctx = b.get('sessionContext') or {}
    return (b.get('principalId'), (ctx.get('attributes') or {}).get('creationDate'),
            b.get('accessKeyId'))


def explicit(row):
    # Recognised identifiers only. No inspection of free text, URLs or document bodies.
    keys = ('commandId', 'invocationId', 'executionId', 'taskId', 'jobId', 'sourceIdentity',
            'sessionTags', 'transitiveTagKeys', 'workflowId', 'assignmentId')
    uid = row.get('userIdentity') or {}
    parts = (row, uid, uid.get('sessionContext'), row.get('requestParameters'),
             row.get('responseElements'), row.get('additionalEventData'))
    return any(isinstance(p, dict) and any(p.get(k) for k in keys) for p in parts)


def coverage(rows, controlled):
    grants = [r for r in rows if operation(r) == ISSUE and 'errorCode' not in r]
    issued = [triple(r, True) for r in grants if all(triple(r, True))]
    counts = [dict(total=0, explicit=0, temporary=0, one_earlier=0, many_earlier=0,
                   concurrent_only=0, absent=0, partial_mismatch=0) for _ in aws.ROLES]
    for r in rows:
        if operation(r) != TARGET:
            continue
        y = int(not r['should_sample']) if controlled else aws.ROLES.index(r['label'])
        c = counts[y]
        c['total'] += 1
        c['explicit'] += int(explicit(r))
        if not role(r):
            continue
        c['temporary'] += 1
        key = triple(r, False)
        earlier = sum(g == key and g[1] < r['eventTime'] for g in issued)
        same = any(g == key and g[1] == r['eventTime'] for g in issued)
        level = ('many_earlier' if earlier > 1 else 'one_earlier' if earlier else
                 'concurrent_only' if same else 'absent')
        c[level] += 1
        if level == 'absent' and all(key):
            c['partial_mismatch'] += any(g[1:] == key[1:] and g[0] != key[0]
                                         and g[1] <= r['eventTime'] for g in issued)
    return dict(grants=len(grants), usable=len(issued), by_role=counts)


def collect():
    real = read(aws.URL, aws.SIZE, aws.SHA256)
    require(Counter(r['label'] for r in real) == aws.COUNTS
            and len(deduplicate(real)) == len(real), 'AWS sample')
    with urlopen(URL, timeout=60) as f:
        blob = f.read(10485760)
    require(sha256(blob).hexdigest() == SHA, 'unexpected test archive')
    with ZipFile(BytesIO(blob)) as archive:
        raw = json.loads(archive.read('merged_cloudtrail.json'))['Records']
    test = deduplicate(raw)
    require((len(raw), len(test)) == (24087, 24079)
            and all(type(r['should_sample']) is bool for r in test), 'Ariel sample')
    return dict(digests=[aws.SHA256, SHA], patterns=patterns(real),
                chronology=chronology(real), aws=coverage(real, False), ariel=coverage(test, True))


def report(saved):
    require(saved['digests'] == [aws.SHA256, SHA], 'source versions')
    result = {g: {str(w): evaluate(saved['patterns'], g, w) for w in WINDOWS}
              for g in POPULATIONS}
    for key, totals in [('aws', [93, 3]), ('ariel', [12, 12])]:
        by_role = saved[key]['by_role']
        require(0 <= saved[key]['usable'] <= saved[key]['grants'], 'issuance totals')
        require([c['total'] for c in by_role] == totals, 'event totals')
        for c in by_role:
            require(all(type(x) is int and x >= 0 for x in c.values())
                    and c['temporary'] <= c['total'] and c['explicit'] <= c['total']
                    and c['partial_mismatch'] <= c['absent']
                    and c['temporary'] == c['one_earlier'] + c['many_earlier']
                    + c['concurrent_only'] + c['absent'], 'coverage counts')
    for key, totals in [('all', [93, 3]), ('first11', [90, 0]), ('next5', [3, 3]),
                        ('temporary', [42, 3]), ('matched', [1, 2])]:
        require([sum(v[:4]) for v in result[key]['60']['counts']] == totals, 'stratum size')
    for c, g in zip(saved['chronology']['by_role'], result['all']['3600']['counts'], strict=True):
        require(c['linkable'] == sum(g[1:4]) and 0 <= c['anywhere'] <= c['linkable']
                and c['earlier'] >= g[2]+g[3] and c['earlier']+c['later_only'] <= c['anywhere']
                and 0 <= c['later_only'] <= c['later'] <= c['anywhere'], 'time audit counts')
        gap = c['closest_prior_s']
        require((gap is None and not c['earlier']) or
                (type(gap) is int and gap > 0 and c['earlier'] > 0
                 and (gap <= 3600) == bool(g[2]+g[3])), 'inconsistent first gap')
    return result


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--live', action='store_true', help='verify aggregates against pinned sources')
    args = cli.parse_args()
    saved = json.loads(SAVED.read_text(encoding='utf-8'))
    if args.live:
        require(collect() == saved, 'aggregate mismatch')
    print(json.dumps(dict(**report(saved), **{k: saved[k] for k in ('chronology', 'aws', 'ariel')})))
