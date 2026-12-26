"""Passive CloudTrail audit, SHA-pinned ZIP files only. No raw fields exported."""
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from io import BytesIO
from itertools import combinations, groupby
import json
from pathlib import Path
import sqlite3
import sys
from typing import NamedTuple
from zipfile import ZipFile


ROOT = Path(__file__).parent
FILES = {
    'test': ('merged_cloudtrail.json', 24087,
             'd5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0'),
    'train': ('train_labeled.json', 4216,
              '09694486a5336f6771b8062e9fe269779bb91ec100214ba5f40b31f5c49b8183'),
    'base': ('base.json', 16495,
             '01cf810464b0818d4fb2c42b468eeac26192c8a339e73200cbc27d7346f52f64'),
}
MULTI, SINGLE = 'MassGetMultipleBuckets', 'MassGetSingleBucket'
TARGETS = (MULTI, SINGLE)
TAGS = ('any', 'bucket', 'scope', 'prefix', 'principal', 'other')


def check(condition, message):
    if not condition:
        raise ValueError(message)


def present(value):
    return type(value) is str and bool(value.strip())


class Observation(NamedTuple):
    uid: str
    time: int
    listing: bool
    bucket: str | None
    scope: tuple | None
    actor: tuple | None
    text: str | None


def observation(row):
    if row['eventSource'] != 's3.amazonaws.com' or row['eventName'] not in (
            'GetObject', 'ListObjects'):
        return None
    listing = row['eventName'] == 'ListObjects'
    if listing and (row.get('errorCode') or row.get('errorMessage')):
        return None
    dt = datetime.fromisoformat(row['eventTime'].replace('Z', '+00:00'))
    check(dt.tzinfo is not None and not dt.microsecond, 'whole seconds required')
    params = row.get('requestParameters') or {}
    bucket = params.get('bucketName')
    scope = row.get('recipientAccountId'), row.get('awsRegion'), bucket
    identity = row.get('userIdentity') or {}
    actor = identity.get('type'), identity.get('principalId')
    arg = params.get('prefix', '') if listing else params.get('key')
    return Observation(row['eventID'], int(dt.timestamp()), listing,
                       bucket if present(bucket) else None,
                       scope if all(map(present, scope)) else None,
                       actor if all(map(present, actor)) else None,
                       arg if type(arg) is str else None)


def signals(obs, *, drop_lists=False):
    """Include all first-second ties. No within-second ordering assumption."""
    seen = set()
    history = []
    for _, batch in groupby(sorted(obs, key=lambda x: x.time), key=lambda x: x.time):
        events = tuple(batch)
        for r in events:
            if r.listing:
                continue
            same = [v for v in history if r.scope and r.scope == v.scope]
            flags = (bool(history), any(r.bucket and v.bucket == r.bucket for v in history),
                     bool(same), any(r.text and v.text is not None and r.text.startswith(v.text)
                                     for v in same),
                     any(r.actor and v.actor == r.actor for v in same),
                     any(r.scope and v.scope and v.scope[:2] == r.scope[:2]
                         and v.bucket != r.bucket for v in history))
            yield r, r.scope is not None and r.scope not in seen, flags
        seen.update(r.scope for r in events if not r.listing)
        if not drop_lists:
            history.extend(r for r in events if r.listing)


def label(row):
    flag = row.get('should_sample')
    check(type(flag) is bool, 'missing binary reference')
    if not flag:
        return 'routine'
    name = row['attack_name']
    return name if name in TARGETS else 'other_scenarios'


def aggregate(records, obs):
    forecasts = tuple(signals(obs))
    missing = {r.uid: flags[2] for r, _, flags in signals(obs, drop_lists=True)}
    summary = {}
    groups = defaultdict(list)
    buckets = defaultdict(set)
    links = defaultdict(set)
    # Labels enter only here, after the two passes on projected inputs.
    for r, first, flags in forecasts:
        meaning = label(records[r.uid])
        for group in (meaning, 'mass' if meaning in TARGETS else None):
            if group is None:
                continue
            if r.bucket:
                buckets[group].add(r.bucket)
            if r.scope:
                links[group].add(r.scope)
            groups[group].append((r, first, flags))
    for name in (*TARGETS, 'mass', 'routine', 'other_scenarios'):
        vals = groups[name]
        detail = {'buckets': len(buckets[name]), 'scopes': len(links[name]),
                  'no_scope': sum(r.scope is None for r, _, _ in vals),
                  'no_actor': sum(r.actor is None for r, _, _ in vals)}
        for mode, sample in [('all', vals), ('first', [x for x in vals if x[1]])]:
            detail[mode] = dict(reads=len(sample),
                                **{k: sum(f[i] for _, _, f in sample) for i, k in enumerate(TAGS)},
                                dropped=sum(missing[r.uid] for r, _, _ in sample))
        summary[name] = detail
    summary['shared_buckets'] = len(buckets['mass'] & buckets['routine'])
    summary['shared_scopes'] = len(links['mass'] & links['routine'])
    summary['same_read_second'] = len({r.time for r, _, _ in groups['routine']} &
                                      {r.time for r, _, _ in groups['mass']})
    return summary, buckets


def posthoc(records, obs):
    """Audit the labels of precursor observations. Not inputs to signals()."""
    labels = {e.uid: label(records[e.uid]) for e in obs}
    lookups = [e for e in obs if e.listing]
    counts = Counter()
    ids = defaultdict(set)
    for r in obs:
        if r.listing or labels[r.uid] not in TARGETS:
            continue
        matches = [z.uid for z in lookups if r.scope and r.actor and z.scope == r.scope
                   and z.actor == r.actor and z.time < r.time]
        group = {labels[uid] for uid in matches}
        name = ('missing' if not group else 'routine' if group == {'routine'}
                else 'same' if group == {labels[r.uid]} else 'mixed_or_other')
        counts[name] += 1
        ids[name].update(matches)
    return {k: [counts[k], len(ids[k])] for k in ('routine', 'same', 'missing', 'mixed_or_other')}


def recheck(rows, summary):
    """Recount principal comparisons by SQL on original whole-second strings.

    Unlike signals(), this selects all qualifying earlier rows per read, and
    uses no ordering of the stream, timestamp conversion or observation object.
    """
    db = sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE log(id TEXT PRIMARY KEY, t TEXT, op TEXT, a TEXT, '
                   'region TEXT, bucket TEXT, who TEXT, role TEXT, tag TEXT)')
        for r in rows:
            if r['eventSource'] != 's3.amazonaws.com':
                continue
            op = r['eventName']
            if op not in ('ListObjects', 'GetObject'):
                continue
            if op == 'ListObjects' and (r.get('errorCode') or r.get('errorMessage')):
                continue
            stamp = r['eventTime']
            check(len(stamp) == 20 and stamp.endswith('Z'), 'not UTC seconds')
            ident = r.get('userIdentity') or {}
            who, role = ident.get('principalId') or None, ident.get('type') or None
            tag = 'routine' if not r['should_sample'] else r['attack_name']
            if tag not in TARGETS and tag != 'routine':
                tag = 'other_scenarios'
            db.execute('INSERT OR IGNORE INTO log VALUES(?,?,?,?,?,?,?,?,?)',
                       (r['eventID'], stamp, op, r['recipientAccountId'], r['awsRegion'],
                        r['requestParameters']['bucketName'], who, role, tag))
        db.execute('CREATE INDEX by_op ON log(op,t)')
        counts = defaultdict(Counter)
        for tag, first, same, other, actor in db.execute("""
            SELECT r.tag,
                NOT EXISTS (SELECT 1 FROM log z WHERE z.op='GetObject' AND z.t<r.t
                     AND z.a=r.a AND z.region=r.region AND z.bucket=r.bucket),
                EXISTS (SELECT 1 FROM log z WHERE z.op='ListObjects' AND z.t<r.t
                     AND z.a=r.a AND z.region=r.region AND z.bucket=r.bucket),
                EXISTS (SELECT 1 FROM log z WHERE z.op='ListObjects' AND z.t<r.t
                     AND z.a=r.a AND z.region=r.region AND z.bucket<>r.bucket),
                EXISTS (SELECT 1 FROM log z WHERE z.op='ListObjects' AND z.t<r.t
                     AND z.a=r.a AND z.region=r.region AND z.bucket=r.bucket
                     AND z.role=r.role AND z.who=r.who)
            FROM log r WHERE r.op='GetObject'
        """):
            for cut in (('all', 'first') if first else ('all',)):
                counts[tag, cut].update(reads=1, scope=same, other=other, principal=actor)
        for name in (*TARGETS, 'routine', 'other_scenarios'):
            for cut in ('all', 'first'):
                for column in ('reads', 'scope', 'other', 'principal'):
                    check(summary[name][cut][column] == counts[name, cut][column],
                          'SQL cross-check failed')
        for tag, n, lists in db.execute("""
            SELECT CASE WHEN s.tag=r.tag THEN 'same' ELSE s.tag END AS source,
                   COUNT(DISTINCT r.id), COUNT(DISTINCT s.id)
            FROM log r JOIN log s ON s.t<r.t AND s.a=r.a AND s.region=r.region
              AND s.bucket=r.bucket AND s.role=r.role AND s.who=r.who
            WHERE r.op='GetObject' AND s.op='ListObjects' AND r.tag IN (?,?)
            GROUP BY source
        """, TARGETS):
            check(summary['posthoc'][tag] == [n, lists], 'precursor check failed')
    finally:
        db.close()


def study(folder):
    report = {'plan': sha256((ROOT/'CLOUD192_PLAN.md').read_bytes().replace(
        b'\r\n', b'\n')).hexdigest(), 'files': {}}
    ids, buckets = {}, {}
    for key, (member, expected, digest) in FILES.items():
        path = folder / (digest + '.zip')
        if not path.exists():
            path = folder / {'base': 'base_a.zip', 'train': 'train_labeled_a.zip',
                             'test': 'labeled_cloudtrail_a.zip'}[key]
        raw = path.read_bytes()
        check(sha256(raw).hexdigest() == digest, 'input changed')
        with ZipFile(BytesIO(raw)) as z:
            rows = json.loads(z.read(member))['Records']
        check(len(rows) == expected, 'wrong number of rows')
        records = {}
        for r in rows:
            uid = r['eventID']
            check(present(uid) and records.setdefault(uid, r) == r, 'conflicting event')
        ids[key] = set(records)
        obs = [e for row in records.values() if (e := observation(row))]
        signals_table, scopes = aggregate(records, obs)
        buckets[key] = scopes
        check(aggregate(records, obs[::-1])[0] == signals_table, 'row order sensitivity')
        signals_table['posthoc'] = posthoc(records, obs)
        recheck(rows, signals_table)
        unique = len(records)
        lists = [r for r in obs if r.listing]
        report['files'][key] = dict(
            sha256=digest, rows=len(rows), unique=unique, duplicates=len(rows)-unique,
            marked_rows=sum(bool(r.get('should_sample')) for r in rows),
            lists=len(lists), lists_without_scope=sum(r.scope is None for r in lists),
            lists_without_actor=sum(r.actor is None for r in lists), groups=signals_table)
    overlap = {}
    for a, b in combinations(FILES, 2):
        overlap[a + '_' + b] = dict(
            event_ids=len(ids[a] & ids[b]),
            read_buckets=len(set().union(*buckets[a].values()) & set().union(*buckets[b].values())),
            mass_buckets=len(buckets[a]['mass'] & buckets[b]['mass']),
            routine_buckets=len(buckets[a]['routine'] & buckets[b]['routine']))
    report['overlap'] = overlap
    train = report['files']['train']['groups']
    m, r = train['mass']['all'], train['routine']['all']
    report['passes'] = (m['scope'] > m['other'] and r['scope'] <= r['other']
                        if m['reads'] and r['reads'] else None)
    return report


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    result = study(Path(sys.argv[1]))
    path = ROOT/'cloud192.json'
    if sys.argv[2:]:
        with path.open('x', encoding='ascii', newline='\n') as f:
            print(json.dumps(result, indent=2), file=f)
    check(json.loads(path.read_bytes()) == result, 'derived results differ')
    print('passes', result['passes'], 'overlap', result['overlap'])
    for name, run in result['files'].items():
        print(name, {k: v for k, v in run.items() if k != 'groups'})
        for label_name in (*TARGETS, 'mass', 'routine', 'other_scenarios'):
            row = run['groups'][label_name]
            print(label_name, row['scopes'], tuple(row['all'].values()), tuple(row['first'].values()))
