"""Count strictly earlier STS issuances in the pinned CloudTrail TEST archive, offline."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import gettempdir
from zipfile import ZipFile

from .audit import DIGEST


RESULT = Path(__file__).with_name('session_link.json')
LOCAL = Path(gettempdir()) / 'lab02-cloud-observations' / (DIGEST + '.zip')


def _field(record, name):
    value = record.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError('missing or malformed linkage field')
    return value


def _utc(record, name):
    value = _field(record, name)
    try:
        return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    except ValueError:
        raise ValueError('expected a UTC timestamp at second resolution') from None


def _deduplicate(records):
    unique = {}
    copies = Counter()
    for row in records:
        eid = _field(row, 'eventID')
        if eid in unique:
            if row != unique[eid]:
                raise ValueError('conflicting copies of one CloudTrail event ID')
            copies[eid] += 1
        else:
            unique[eid] = row
    return list(unique.values()), len(copies)


def _shared(events):
    recipients = defaultdict(set)
    rows = 0
    for e in events:
        if 'sharedEventID' in e:
            recipients[_field(e, 'sharedEventID')].add(_field(e, 'recipientAccountId'))
            rows += 1
    return {
        'events_with_shared_id': rows,
        'shared_ids': len(recipients),
        'ids_with_distinct_recipients': sum(len(s) >= 2 for s in recipients.values()),
        'distinct_recipient_pairs': sum(len(s) * (len(s) - 1) // 2 for s in recipients.values()),
    }


def _compare(index, requests):
    counts = Counter(strict_unique=0, strict_multiple=0, same_second_only=0, no_candidate=0,
                     strict_and_same_second=0, same_second_multiple=0,
                     unique_with_different_temporary_id=0)
    selected = set()
    for principal, created, temporary, when in requests:
        prior = []
        simultaneous = 0
        for issued, key, eid in index(principal, created, temporary):
            if issued < when:
                prior.append((key, eid))
            elif issued == when:
                simultaneous += 1
        counts['same_second_multiple'] += simultaneous > 1
        if not prior:
            counts['same_second_only' if simultaneous else 'no_candidate'] += 1
            continue
        counts['strict_and_same_second'] += simultaneous > 0
        if len(prior) > 1:
            counts['strict_multiple'] += 1
        else:
            counts['strict_unique'] += 1
            counts['unique_with_different_temporary_id'] += prior[0][0] != temporary
            selected.add(prior[0][1])
    return dict(counts, distinct_issues_selected=len(selected))


def summarize(records):
    events, copied = _deduplicate(records)
    roles = [e for e in events if e['eventSource'] == 'sts.amazonaws.com'
             and e['eventName'] == 'AssumeRole' and not e.get('errorCode')]
    principals = defaultdict(list)
    created = defaultdict(list)
    credentials = defaultdict(list)
    for e in roles:
        response = e['responseElements']
        p = _field(response['assumedRoleUser'], 'assumedRoleId')
        k = _field(response['credentials'], 'accessKeyId')
        t = _utc(e, 'eventTime')
        item = (t, k, e['eventID'])
        principals[p].append(item)
        created[p, t].append(item)
        credentials[k].append((p, t))

    requests, reads = [], []
    conflicts = Counter(missing_id_in_issues=0, repeated_id_in_issues=0, principal_differs=0,
                        creation_only_differs=0, both_differ=0, both_agree=0)
    for e in events:
        identity = e['userIdentity']
        if identity.get('type') != 'AssumedRole':
            continue
        p = _field(identity, 'principalId')
        c = _utc(identity['sessionContext']['attributes'], 'creationDate')
        k = _field(identity, 'accessKeyId')
        request = (p, c, k, _utc(e, 'eventTime'))
        requests.append(request)
        if e['eventSource'] == 's3.amazonaws.com' and e['eventName'] == 'GetObject':
            reads.append(request)
        # Whole-archive consistency cross-check only. Never supply future rows to a decision.
        matches = credentials.get(k, ())
        if not matches:
            conflicts['missing_id_in_issues'] += 1
        elif len(matches) > 1:
            conflicts['repeated_id_in_issues'] += 1
        else:
            other, stamp = matches[0]
            if other != p:
                conflicts['both_differ' if stamp != c else 'principal_differs'] += 1
            else:
                conflicts['creation_only_differs' if stamp != c else 'both_agree'] += 1

    def cohort(rows):
        return {
            'events': len(rows),
            'distinct_temporary_ids': len({r[2] for r in rows}),
            'principal': _compare(lambda p, c, k: principals.get(p, ()), rows),
            'principal_created': _compare(lambda p, c, k: created.get((p, c), ()), rows),
            'all_three': _compare(lambda p, c, k: (x for x in created.get((p, c), ())
                                                  if x[1] == k), rows),
        }

    return {
        'rows': len(records), 'distinct_events': len(events),
        'copied_event_ids': copied, 'duplicate_rows': len(records) - len(events),
        'all_shared': _shared(events), 'issued_shared': _shared(roles),
        'issues': len(roles), 'distinct_issued_principals': len(principals),
        'distinct_issued_temporary_ids': len(credentials),
        'reused_principals': sum(len(s) > 1 for s in principals.values()),
        'reused_principal_seconds': sum(len(s) > 1 for s in created.values()),
        'temporary_id_cross_check_whole_archive': dict(conflicts),
        'assumed_role': cohort(requests), 's3_get_object_assumed_role': cohort(reads),
        'independent_task_outcomes': None, 'phase_accuracy': None, 'arrival_latency': None,
    }


def audit(raw):
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError('public TEST archive differs from the declared revision')
    with ZipFile(BytesIO(raw)) as archive:
        rows = json.loads(archive.read('merged_cloudtrail.json'))['Records']
    return dict(archive_sha256=DIGEST, **summarize(rows))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, default=LOCAL)
    parser.add_argument('--record', action='store_true', help='print aggregate without comparison')
    args = parser.parse_args()
    result = audit(args.archive.read_bytes())
    if not args.record and result != json.loads(RESULT.read_bytes()):
        raise ValueError('session linkage aggregate differs')
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
