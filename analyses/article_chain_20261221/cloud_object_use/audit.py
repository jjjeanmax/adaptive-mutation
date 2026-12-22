"""Offline, aggregate-only audit of object references across two service logs."""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile


DIGEST = 'd5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0'
S3 = 's3.amazonaws.com'
PROCESSOR = 'rekognition.amazonaws.com'
OPERATIONS = {(S3, 'PutObject'), (S3, 'GetObject'), (PROCESSOR, 'DetectLabels')}
EXPECTED = Path(__file__).with_name('expected.json')


def require(ok):
    if not ok:
        raise ValueError('incompatible observation')


def field(row, name):
    value = row[name]
    require(isinstance(value, str) and bool(value.strip()))
    return value


@dataclass(frozen=True)
class Event:
    """Matching has no clock, row number, user agent, IP address or scenario fields."""
    operation: str
    scope: tuple
    key: str
    role: tuple
    session: str
    service: str
    size: int | None


def project(row):
    source, op = field(row, 'eventSource'), field(row, 'eventName')
    if (source, op) not in OPERATIONS or row.get('errorCode'):
        return None
    who = row['userIdentity']
    if who.get('type') != 'AssumedRole':
        return None
    session = who['sessionContext']
    role = (field(session['sessionIssuer'], 'principalId'), field(who, 'principalId'))
    token = field(who, 'accessKeyId')
    params = row['requestParameters']
    if source == S3:
        bucket, key = field(params, 'bucketName'), field(params, 'key')
        size = row['additionalEventData']['bytesTransferredIn' if op == 'PutObject'
                                          else 'bytesTransferredOut']
        require(type(size) is int)
        if size <= 0:
            return None
        service = field(who, 'invokedBy') if 'invokedBy' in who else ''
    else:
        target = params['image']['s3Object']
        bucket, key = field(target, 'bucket'), field(target, 'name')
        size, service = None, source
    scope = field(row, 'recipientAccountId'), field(row, 'awsRegion'), bucket
    observation = Event(op, scope, key, role, token, service, size)
    when = datetime.strptime(field(row, 'eventTime'), '%Y-%m-%dT%H:%M:%SZ')
    return observation, when, field(row, 'requestID')


def observations(rows):
    seen, requests, clock = {}, set(), {}
    tasks = defaultdict(list)
    for row in rows:
        event_id = field(row, 'eventID')
        x = project(row)
        if event_id in seen:
            require(seen[event_id] == x)
            continue
        seen[event_id] = x
        if x is None:
            continue
        event, ts, rid = x
        require(rid not in requests)
        requests.add(rid)
        # Keep distinct rows distinct even if their projected values coincide.
        clock[id(event)] = ts
        tasks[event.operation].append(event)
    return tasks, clock, len(seen)


def by_object(events):
    result = defaultdict(list)
    for event in events:
        result[event.scope, event.key].append(event)
    return result


def same_actor(a, b):
    return a.scope == b.scope and a.role == b.role and a.service == b.service


def distribution(n):
    return 'none' if not n else 'one' if n == 1 else 'many'


def count_candidates(probes, pool, match):
    result = dict(none=0, one=0, many=0)
    for probe in probes:
        result[distribution(sum(match(probe, x) for x in pool))] += 1
    return result


def reverse(uses, reads):
    """For each processing call, retain all candidate reads under each projection."""
    conditional = Counter()
    objects = by_object(reads)
    for use in uses:
        candidates = objects.get((use.scope, use.key), ())
        matches = sum(same_actor(use, r) for r in candidates)
        conditional[distribution(len(candidates)) + '_to_' + distribution(matches)] += 1
    return {
        'object_then_role_and_service': dict(conditional),
        'scope_role_and_service': count_candidates(uses, reads, same_actor),
        'object': count_candidates(uses, reads, lambda u, r: u.scope == r.scope and u.key == r.key),
        'object_role': count_candidates(uses, reads, lambda u, r: u.scope == r.scope
                                        and u.key == r.key and u.role == r.role),
        'object_service': count_candidates(uses, reads, lambda u, r: u.scope == r.scope
                                           and u.key == r.key and u.service == r.service),
        'object_role_and_service': count_candidates(
            uses, reads, lambda u, r: same_actor(u, r) and u.key == r.key),
    }


def source_and_use(uploads, reads, uses):
    """Retrospective joins. Neither a timestamp nor the position in the file breaks ties."""
    sources, destinations = by_object(uploads), by_object(uses)
    counts = Counter(registered=0, same_size=0, unique_source=0, unique_use=0,
                     unique_use_same_actor=0, same_temporary_id=0)
    linked = []
    for r in reads:
        key = r.scope, r.key
        src, dst = sources.get(key, ()), destinations.get(key, ())
        counts['registered'] += 1
        counts['unique_source'] += len(src) == 1
        counts['unique_use'] += len(dst) == 1
        same_size = len(src) == 1 and src[0].size == r.size
        same_use = len(dst) == 1 and same_actor(r, dst[0])
        counts['same_size'] += same_size
        counts['unique_use_same_actor'] += same_use
        if same_size and same_use:
            linked.append((src[0], r, dst[0]))
            counts['same_temporary_id'] += r.session == dst[0].session
    return linked, dict(counts)


def controls(chains, direct):
    by_session = defaultdict(list)
    other = by_object(direct)
    both = same_size = other_role = also_direct = 0
    for _, r, use in chains:
        by_session[r.scope, r.role, r.session, r.size, r.service].append((r, use))
        matches = other.get((r.scope, r.key), ())
        if matches:
            both += 1
            same_size += all(x.size == r.size for x in matches)
            other_role += all(x.role != r.role for x in matches)
            also_direct += len(matches)
    n_groups = n_objects = wrong_actor_ok = wrong_exact_ok = 0
    for group in by_session.values():
        if len(group) < 2:
            continue
        n_groups += 1
        n_objects += len(group)
        ordered = sorted(group, key=lambda x: x[0].key)
        require(len({x.key for x, _ in ordered}) == len(ordered))
        # Deliberately re-pair different objects, without modifying original records.
        for (r, _), (_, substitute) in zip(ordered, ordered[1:] + ordered[:1]):
            wrong_actor_ok += same_actor(r, substitute)
            wrong_exact_ok += same_actor(r, substitute) and r.key == substitute.key
    return {
        'objects_also_read_directly': both, 'direct_reads_of_these_objects': also_direct,
        'all_direct_sizes_equal': same_size, 'all_direct_roles_differ': other_role,
        'session_size_groups': len(by_session), 'nontrivial_groups': n_groups,
        'rotated_objects': n_objects, 'rotated_actor_matches': wrong_actor_ok,
        'rotated_exact_matches': wrong_exact_ok,
    }


def timing(chains, clock):
    """Classify already fixed links; simultaneous service timestamps give no order."""
    counts = Counter(earlier_earlier=0, earlier_same=0, same_earlier=0, same_same=0)
    sessions = [set(), set(), set()]
    for triple in chains:
        p, r, u = [clock[id(e)] for e in triple]
        first = 'earlier' if p < r else 'same' if p == r else 'later'
        second = 'earlier' if r < u else 'same' if r == u else 'later'
        counts[first + '_' + second] += 1
        if p < r < u:
            for observed, event in zip(sessions, triple):
                observed.add((event.role, event.session))
    return {'ordering': dict(counts), 'strict_sessions_upload_read_use': [len(s) for s in sessions]}


def summarize(rows):
    groups, clock, unique = observations(rows)
    uploads, reads, uses = (groups[op] for op in ('PutObject', 'GetObject', 'DetectLabels'))
    delegated = [r for r in reads if r.service]
    direct = [r for r in reads if not r.service]
    linked, counts = source_and_use(uploads, delegated, uses)
    require(len(by_object(delegated)) == len(delegated))
    return {
        'archive_rows': len(rows), 'distinct_event_ids': unique,
        'puts': len(uploads), 'reads': len(reads), 'uses': len(uses),
        'direct_reads': len(direct), 'service_reads': len(delegated),
        'distinct_put_objects': len(by_object(uploads)),
        'distinct_read_objects': len(by_object(reads)),
        'distinct_use_objects': len(by_object(uses)),
        'distinct_service_read_objects': len(by_object(delegated)),
        'distinct_service_read_roles': len({r.role for r in delegated}),
        'distinct_service_read_sessions': len({(r.role, r.session) for r in delegated}),
        'distinct_use_sessions': len({(u.role, u.session) for u in uses}),
        'links': counts, 'complete': len(linked), 'reverse': reverse(uses, reads),
        'controls': controls(linked, direct), 'timing': timing(linked, clock),
    }


def report(raw):
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError('unexpected archive hash')
    with ZipFile(BytesIO(raw)) as archive:
        rows = json.loads(archive.read('merged_cloudtrail.json'))['Records']
    return {'sha256': DIGEST, **summarize(rows)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    args = parser.parse_args()
    result = report(args.archive.read_bytes())
    require(result == json.loads(EXPECTED.read_bytes()))
    print(json.dumps(result, sort_keys=True, indent=2))
