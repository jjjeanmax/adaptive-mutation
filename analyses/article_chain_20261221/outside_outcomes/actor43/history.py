"""Event-role comparison, not a phase labeler. Persist aggregate counts only."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from io import BytesIO
from itertools import groupby
import json
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'transfer42'))
from replay import URL, SHA, TARGET, read, aws, deduplicate, require
from past_role import predict

SAVED = HERE / 'counts.json'
FIELDS = ('type', 'accountId', 'principalId')
ROLES = ('incident_or_scenario', 'staff')
CUT = 11 * 86400
BOTH = 2


def public(row):
    # Explicit projection. The current error flag enters history after the whole second.
    uid = row.get('userIdentity') or {}
    principal = tuple(uid.get(k) for k in FIELDS)
    if not all(type(v) is str and v for v in principal):
        principal = None
    clock = row['eventTime']
    require(clock.endswith('Z') and len(clock) == 20, 'second-resolution UTC required')
    time = int(datetime.fromisoformat(clock.replace('Z', '+00:00')).timestamp())
    operation = row['eventSource'], row['eventName']
    return time, operation, principal, 'errorCode' in row


def features(rows):
    # Last observation / error is sufficient for two presence flags.
    recent = {}
    last = -1
    for t, batch in groupby(map(public, rows), lambda p: p[0]):
        require(t > last, 'unsorted stream')
        last = t
        batch = list(batch)

        def flags(key):
            return tuple(t - stamp <= 60 for stamp in recent.get(key, (t-61, t-61)))

        for _, op, who, _ in batch:
            base = op + flags(op[0])
            yield t, base, base + flags(who) if who is not None else None
        for _, op, who, failed in batch:
            for key in (op[0], who):
                if key is not None:
                    recent[key] = (t, t if failed else recent.get(key, (t, t-61))[1])


def train(features_in, truth, cut):
    tables = ({}, {})
    for (t, base, extended), y in zip(features_in, truth, strict=True):
        if t < cut and y is not None:
            for table, key in zip(tables, (base, extended)):
                if key is not None:
                    table.setdefault(key, [0, 0])[y] += 1
    return tables


def outputs(tables, candidates):
    for t, base, extended in candidates:
        a, b = tables
        yield (base[:2] == TARGET, base not in a, extended not in b, extended is None,
               predict(a.get(base, (0, 0))), predict(b.get(extended, (0, 0))))


def matrix(patterns, target, role):
    shifts = [[0] * 3 for _ in range(3)]
    unseen = [0, 0]
    missing = 0

    def result(p):
        return BOTH if p == BOTH else int(p != role)

    for focus, new1, new2, absent, p, q, y, n in patterns:
        require(all(type(v) is int and v in (0, 1) for v in (focus, new1, new2, absent, y))
                and type(n) is int and n > 0
                and all(type(v) is int and 0 <= v <= 2 for v in (p, q))
                and new2 >= max(new1, absent)
                and (not new1 or p == BOTH) and (not new2 or q == BOTH), 'bad pattern')
        if role == y and (not target or focus):
            shifts[result(p)][result(q)] += n
            unseen[0] += new1 * n
            unseen[1] += new2 * n
            missing += absent * n
    before = list(map(sum, shifts))
    after = list(map(sum, zip(*shifts)))
    total = sum(before)
    require(total > 0, 'missing evaluation group')
    passed = [5*c >= 4*total and 20*e <= total for c, e, _ in (before, after)]
    return dict(before=before, after=after, shifts=shifts, unseen=unseen,
                missing=missing, passes=passed)


def match(rows, truth, values):
    """Match only within a source. Identifiers are compared locally, never returned."""
    bins = defaultdict(lambda: defaultdict(lambda: [[], []]))
    for row, y, (t, base, extended) in zip(rows, truth, values, strict=True):
        if y is None:
            continue
        uid = row.get('userIdentity') or {}
        # An absent field and an explicit null are distinct, including in the request.
        def take(obj, field):
            return (field in obj, json.dumps(obj.get(field), sort_keys=True))
        op = base[:2]
        same = op + tuple(take(uid, k) for k in FIELDS) + tuple(
            take(row, k) for k in ('awsRegion', 'sourceIPAddress', 'userAgent', 'requestParameters'))
        history = same + base[2:]
        # Descriptive checks after scoring. Never infer a session or a task
        # from a reused pseudonym. Omit rows missing the required fields.
        if extended is not None and op == TARGET:
            subject = same + extended[2:]
            bins['list', 'subject_history'][subject][y].append(t)
            if uid.get('accessKeyId'):
                bins['list', 'same_id'][subject + (uid['accessKeyId'],)][y].append(t)
        for mode, key in (
            ('operation', op), ('request', same), ('service_history', history),
            ('plus_result', history + ('errorCode' in row,)),
        ):
            bins['list' if op == TARGET else 'other', mode][key][y].append(t)
    out = {}
    for (population, mode), groups in sorted(bins.items()):
        mixed = [(a, b) for a, b in groups.values() if a and b]
        counts = Counter((len(a), len(b)) for a, b in mixed)
        out.setdefault(population, {})[mode] = [[i, j, n] for (i, j), n in sorted(counts.items())]
        if population == 'list' and mode in ('service_history', 'subject_history', 'same_id'):
            out[population][mode+'_gap_seconds'] = min(
                (abs(t - u) for a, b in mixed for t in a for u in b), default=None)
    return out


def pairs(hist):
    result = [0] * 5
    for a, b, groups in hist:
        require(all(type(v) is int and v > 0 for v in (a, b, groups)), 'bad group')
        for i, count in enumerate((1, a, b, a*b, min(a, b))):
            result[i] += groups * count
    return result


def compare(rows, truth, tables, cut):
    f = list(features(rows))
    indices = [i for i, (t, _, _) in enumerate(f) if t >= cut]
    set_indices = set(indices)
    pred = list(outputs(tables, (f[i] for i in indices)))
    inverted = [
        dict(r, label=aws.ROLES[1-truth[i]] if truth[i] is not None else 'flipped',
             should_sample=not r.get('should_sample', False), attack_name='flipped')
        if i in set_indices else r for i, r in enumerate(rows)
    ]
    check = (v for v in features(inverted) if v[0] >= cut)
    require(pred == list(outputs(tables, check)), 'label dependence')
    counts = Counter((*map(int, p), truth[i]) for p, i in zip(pred, indices, strict=True)
                     if truth[i] is not None)
    return dict(patterns=[[*k, n] for k, n in sorted(counts.items())],
                matched=match(rows, truth, f), checked=len(indices))


def aggregate(real, controlled):
    require(Counter(row['label'] for row in real) == aws.COUNTS, 'unexpected labels')
    training = [aws.ROLES.index(row['label']) if row['label'] in aws.ROLES else None
                for row in real]
    begin = public(real[0])[0]
    cut = begin - begin % 86400 + CUT
    tables = train(features(real), training, cut)
    require([sum(pair[y] for pair in tables[0].values()) for y in range(2)] == [3714, 261],
            'training size')
    require(all(type(r['should_sample']) is bool for r in controlled), 'bad scenario label')
    labels = [int(not row['should_sample']) for row in controlled]
    return dict(digests=[aws.SHA256, SHA], aws=compare(real, training, tables, cut),
                ariel=compare(controlled, labels, tables, 0))


def collect():
    with urlopen(URL, timeout=60) as f:
        wire = f.read(10485760)
    require(sha256(wire).hexdigest() == SHA, 'unexpected archive')
    with ZipFile(BytesIO(wire)) as z:
        raw = json.loads(z.read('merged_cloudtrail.json'))['Records']
    ordered = deduplicate(raw)
    require((len(raw), len(ordered)) == (24087, 24079), 'deduplication')
    return aggregate(read(aws.URL, aws.SIZE, aws.SHA256), ordered)


def report(saved):
    require(saved['digests'] == [aws.SHA256, SHA], 'source versions')
    result = {}
    for name in ('aws', 'ariel'):
        data = saved[name]
        output = result[name] = {}
        for mode in ('list', 'all'):
            output[mode] = [matrix(data['patterns'], mode == 'list', y) for y in range(2)]
        for pop in ('list', 'other'):
            output['matched_' + pop] = {
                k: pairs(v) if isinstance(v, list) else v for k, v in data['matched'][pop].items()}
    return result


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--live', action='store_true')
    args = cli.parse_args()
    saved = json.loads(SAVED.read_bytes())
    if args.live:
        require(collect() == saved, 'aggregate mismatch')
    print(json.dumps(report(saved), indent=2))
