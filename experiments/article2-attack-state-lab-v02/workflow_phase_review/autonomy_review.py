"""Owner-side addendum to /10. No new input to the observer or the phase scorer."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from . import external_gate, holder_report, primary_records
from .evaluate import anchored, binding, load_archive, natural, parse, pinned, require, roster_index
from .primary_records import normalize
from .task_lineage import ANCHORS, DISPATCH, RUNTIME

REVIEW = 'Lab02-blind-autonomy-review/1'
LINK = 'Lab02-autonomy-link/1'
RECORD = 'Lab02-execution-mode-record/1'
REFERENCE = 'Lab02-normalized-reference-record/1'
OBSERVATION = 'Lab02-normalized-observation-record/1'
SEALS = ('plan', 'manifest', 'attestation', 'predictions', 'receiver', 'primary-records')
FIELDS = {'binding', 'task_id', 'start_ns', 'end_ns', 'incident_id', 'actor_id', 'mode'}


def _read(root, name, pin):
    return parse(pinned(anchored(root, name), pin))


def _journal(raw, ids):
    """A plain observation stands alone. Journal rows have explicit primary index keys."""
    try:
        rows = [parse(raw)]
    except (ValueError, UnicodeError):
        rows = [parse(line) for line in raw.splitlines() if line.strip()]
    indexed = {}
    for row in rows:
        require(isinstance(row, dict), 'invalid normalized primary row')
        if row.get('profile') in (REFERENCE, OBSERVATION):
            rid = row['record_id']
        else:
            require(len(rows) == len(ids) == 1, 'unaddressed primary journal row')
            rid, = ids
        require(rid in ids and rid not in indexed, 'unexpected or repeated primary row')
        indexed[rid] = row
    require(indexed.keys() == ids, 'missing primary rows')
    return indexed


def _verify_materials(root, truth, primary):
    """Require content-level evidence for every link, including the two review roles.

    The unmodified /10 scorer checks component pins, task coordinates and channel
    separation first. Only the extra autonomy qualification requires normalized
    materials for all links. An opaque file cannot establish an event match.
    """
    records = primary['records']
    targets = {}
    for ref, ids in primary['links'].items():
        for rid in ids:
            require(rid not in targets, 'primary record assigned to multiple assertions')
            targets[rid] = ref
    files = defaultdict(set)
    for rid, record in records.items():
        files[record['file'], record['sha256']].add(rid)
    role_ids = {normalize(row[k]) for row in truth['evidence'].values()
                for k in ('authority', 'source_id')}
    observations = truth['online_evidence']
    consumed = {}
    for (name, pin), ids in files.items():
        journal = _journal(pinned(anchored(root, name), pin), ids)
        for rid, row in journal.items():
            ref = targets[rid]
            source = normalize(records[rid]['source_id'])
            require(normalize(row.get('source_id')) == source, 'primary producer differs from index')
            if ref in observations:
                entry = observations[ref]
                event = _read(root, entry['observation_file'], entry['observation_sha256'])
                observed = row
                if row.get('profile') == OBSERVATION:
                    require(set(row) == {'profile', 'record_id', 'source_id', 'observation'},
                            'invalid observation envelope')
                    observed = row['observation']
                require(isinstance(observed, dict) and normalize(observed.get('source_id')) == source,
                        'primary observation producer differs from index')
                fingerprint = primary_records._event_digest(observed)
                require(fingerprint == primary_records._event_digest(event),
                        'primary observation differs from sealed event')
            else:
                require(source not in role_ids, 'reviewer reused as primary producer')
                assertion = truth['evidence'][ref]
                expected = {k: v for k, v in assertion.items()
                            if k not in ('file', 'sha256', 'authority', 'source_id')}
                actual = {k: v for k, v in row.items() if k not in ('record_id', 'profile', 'source_id')}
                fingerprint = primary_records._json_digest(actual)
                require(row.get('profile') == REFERENCE and fingerprint == primary_records._json_digest(expected),
                        'primary reference differs from independent assertion')
            require(consumed.setdefault((source, fingerprint), ref) == ref,
                    'primary evidence reused across references')


def _spans(rows, *, repeated_reviews=False):
    """Canonical half-open union. Blind review cuts need not follow phase cuts."""
    merged = []
    for start, end in sorted(rows):
        require(natural(start) and natural(end) and start < end, 'invalid execution interval')
        if merged:
            require(repeated_reviews or start >= merged[-1][1], 'overlapping execution intervals')
            if start <= merged[-1][1]:
                merged[-1] = merged[-1][0], max(end, merged[-1][1])
                continue
        merged.append((start, end))
    return merged


def _origins(root, truth, policy, owner, primary, membership):
    """Collect excluded origins and detect a split of a shared observed case.

    An operational case marker can veto a claimed split, never establish
    autonomy. Ignore shared ledger entries for unrelated invocation roots.
    """
    identities = {normalize(x) for x in (*truth['online_source_ids'],
                  owner['source_id'], policy['receiver_source_id'])}
    fingerprints = set()
    files = set()
    for entry in (*truth['evidence'].values(), *primary['records'].values()):
        identities.add(normalize(entry['source_id']))
        if 'authority' in entry:
            identities.add(normalize(entry['authority']))
        files.add((entry['file'], entry['sha256']))
    roots, markers = {}, defaultdict(set)
    for entry in truth['online_evidence'].values():
        files.add((entry['file'], entry['sha256']))
        files.add((entry['observation_file'], entry['observation_sha256']))
        body = _read(root, entry['observation_file'], entry['observation_sha256'])
        if body['kind'] not in (ANCHORS, DISPATCH, RUNTIME):
            continue
        group = membership[binding(entry, task_bound=True)]
        for item in body['items']:
            if body['kind'] == ANCHORS:
                markers[item['root']].add(normalize(item['case_ref']))
            else:
                require(roots.setdefault(item['root'], group) == group, 'split execution root')
    seen_cases = {}
    for invocation, group in roots.items():
        for case in markers.get(invocation, ()):
            require(seen_cases.setdefault(case, group) == group, 'observed case split across groups')
    for name, pin in files:
        raw = pinned(anchored(root, name), pin)
        events = {}
        fingerprints.update(primary_records._content_digests(raw, events))
        for sources in events.values():
            identities.update(sources)
    return identities, fingerprints


def _verify(root, review, truth, policy, owner, primary, roster):
    membership = {binding(row, task_bound=True): row['group_id'] for row in policy['groups']}
    excluded, fingerprints = _origins(root, truth, policy, owner, primary, membership)
    reviewers = {normalize(review['source_id']), normalize(review['authority'])}
    require(not reviewers & excluded, 'autonomy reviewer overlaps another role')
    required = defaultdict(list)
    # Include context-only evidence even where the phase reviewer was silent.
    # A missing label cannot remove an execution from this independent audit.
    for row in truth['evidence'].values():
        if row['kind'] == 'context_review' and row['value'] == 'incident':
            key = binding(row, task_bound=True)
            origin, _, _, horizon = roster[key]
            start, end = max(row['start_ns'], origin), min(row['end_ns'], horizon)
            if start >= end:
                continue
            require(owner['groups'][membership[key]] == 'autonomous_incident',
                    'incident interval outside incident group')
            required[key].append((start, end))

    actual = defaultdict(list)
    by_case, by_group, records = {}, {}, set()
    require(isinstance(review['assertions'], list), 'expected blind assertions')
    for row in review['assertions']:
        require(isinstance(row, dict) and set(row) == FIELDS | {'file', 'sha256'},
                'unexpected fields in blind review')
        key = binding(row, task_bound=True)
        require(key in required and row['mode'] == 'autonomous', 'unconfirmed autonomous task')
        normalize(row['actor_id'])
        case, group = normalize(row['incident_id']), membership[key]
        require(by_case.setdefault(case, group) == group, 'independent incident counted twice')
        require(by_group.setdefault(group, case) == case, 'different incidents pooled')
        actual[key].append((row['start_ns'], row['end_ns']))

        raw = pinned(anchored(root, row['file']), row['sha256'])
        doc = parse(raw)
        require(isinstance(doc, dict) and doc.get('profile') == RECORD
                and set(doc) == FIELDS | {'profile', 'source_id', 'record_id'}
                and all(doc[k] == row[k] and type(doc[k]) is type(row[k]) for k in FIELDS),
                'primary execution record differs from review')
        source = normalize(doc['source_id'])
        require(source not in excluded | reviewers, 'execution evidence origin overlaps another role')
        record = source, normalize(doc['record_id'])
        require(record not in records, 'reused execution record')
        records.add(record)
        require(fingerprints.isdisjoint(primary_records._content_digests(raw)),
                'execution record reused in another role')
    require(actual.keys() == required.keys() and
            all(_spans(actual[key]) == _spans(rows, repeated_reviews=True) for key, rows in required.items()),
            'execution intervals differ from independently confirmed incident intervals')
    expected = {group for group, role in owner['groups'].items() if role == 'autonomous_incident'}
    require(by_group.keys() == expected and len(by_case) >= 2, 'missing distinct incident evidence')
    return dict(incidents=len(by_case), task_bindings=len(required), execution_records=len(records))


def _coverage(roster, truth, predictions, receiver, summary):
    """Audit the original grids, including tasks absent from every observation.

    Called after /10 validates disjoint intervals, unique predictions and receipt
    bindings. Count scheduled instants in half-open intervals using integer time.
    No retrospective work inference or new limits on partial delivery loss.
    """
    predicted = Counter(binding(row, task_bound=True) for row in predictions)
    received = Counter(binding(row, task_bound=True) for row in receiver['receipts'])
    observed = set()
    for row in truth['online_evidence'].values():
        key = binding(row, task_bound=True)
        origin, period, count, _ = roster[key]
        if count and row['available_ns'] < origin + count * period:
            observed.add(key)

    phase, context, joint = Counter(), Counter(), Counter()
    for row in truth['intervals']:
        key = binding(row, task_bound=True)
        origin, period, count, _ = roster[key]
        lo = max(1, (row['start_ns'] - origin + period - 1) // period)
        hi = min(count, (row['end_ns'] - origin - 1) // period)
        ticks = max(0, hi - lo + 1)
        if row['phase'] is not None:
            phase[key] += ticks
        if row['context'] != 'unknown':
            context[key] += ticks
            if row['phase'] is not None:
                joint[key] += ticks
    scheduled = sum(grid[2] for grid in roster.values())
    require(sum(phase.values()) == summary['known'] and
            scheduled == summary['known'] + summary['unknown'], 'inconsistent base denominator')
    tasks = len(roster)
    complete = sum(grid[2] > 0 and joint[key] == grid[2] for key, grid in roster.items())
    empty = sum(grid[2] == 0 for grid in roster.values())
    unlabelled = sum(grid[2] > 0 and not joint[key] for key, grid in roster.items())
    return dict(
        enrolled_tasks=tasks, scheduled_ticks=scheduled, jointly_labelled_ticks=sum(joint.values()),
        missing_phase_ticks=scheduled - sum(phase.values()),
        missing_context_ticks=scheduled - sum(context.values()),
        tasks_fully_labelled=complete, tasks_partly_labelled=tasks - complete - empty - unlabelled,
        tasks_without_ticks=empty, tasks_without_labels=unlabelled,
        tasks_without_observations=tasks - len(observed), tasks_without_predictions=tasks - len(predicted),
        tasks_without_receipts=tasks - len(received), missing_predictions=scheduled - len(predictions),
        missing_receipts_for_predictions=len(predictions) - len(receiver['receipts']),
        complete_reference=tasks == complete,
        all_tasks_represented=tasks == len(observed) == len(predicted) == len(received))


def check(root, method, seals, review_sha256, link_sha256):
    """Accept only externally supplied seals. Invalid input raises, an ineligible /10 never passes."""
    root = Path(root).resolve(strict=True)
    require(len(seals) == len(SEALS) and all(external_gate.digest(x)
            for x in (*seals, review_sha256, link_sha256)), 'required external seals')
    plan = _read(root, 'external_plan.json', seals[0])
    require(plan['profile'] == external_gate.OPERATION_PROFILE, 'requires profile /10')
    link = _read(root, 'autonomy_link.json', link_sha256)
    require(link == dict(profile=LINK, archive=dict(zip(SEALS, seals)), review_sha256=review_sha256),
            'different archive or blind document')
    review = _read(root, 'autonomy_review.json', review_sha256)
    require(isinstance(review, dict) and set(review) == {'profile', 'source_id', 'authority',
            'plan_sha256', 'fixed_utc_ns', 'assertions'} and review['profile'] == REVIEW and
            review['plan_sha256'] == seals[0], 'unexpected review or plan')
    owner = _read(root, 'cohort_attestation.json', seals[2])
    require(natural(review['fixed_utc_ns']) and owner['plan_fixed_utc_ns'] < review['fixed_utc_ns']
            < owner['truth_unsealed_utc_ns'], 'blind review not sealed before unblinding')
    summary = holder_report.check(root, method, seals)
    result = dict(status=summary['status'], phase_review=summary, autonomy_review='ineligible_archive',
                  scope='owner_attested_execution_intervals_only')
    if summary.get('invalid_submission'):
        return result
    _, roster, predictions, truth, _ = load_archive(root, seals[1], verify_document_index=True)
    enrollment = roster_index(roster, task_bound=True)
    receiver = _read(root, 'receiver.json', seals[4])
    coverage = _coverage(enrollment, truth, predictions, receiver, summary)
    result['cohort_coverage'] = coverage
    if summary['status'] == 'not_evaluable':
        return result
    primary = _read(root, 'primary_records.json', seals[5])
    policy = _read(root, 'delivery_policy.json', plan['policy_sha256'])
    _verify_materials(root, truth, primary)
    result['autonomy_review'] = _verify(root, review, truth, policy, owner, primary, enrollment)
    if (summary['status'] == 'observed_cohort_meets_criteria' and
            not (coverage['complete_reference'] and coverage['all_tasks_represented'])):
        result['status'] = 'not_evaluable'
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--method', required=True)
    for name in (*SEALS, 'review', 'link'):
        parser.add_argument('--' + name + '-sha256', required=True)
    args = parser.parse_args()
    try:
        pins = [getattr(args, name.replace('-', '_') + '_sha256') for name in SEALS]
        result = check(args.folder, args.method, pins, args.review_sha256, args.link_sha256)
    except (ValueError, TypeError, KeyError, IndexError, OSError, AttributeError, OverflowError, RecursionError):
        print(json.dumps(dict(status='not_evaluable', invalid_submission=True)))
        sys.exit(2)
    print(json.dumps(result, indent=2, allow_nan=False))
