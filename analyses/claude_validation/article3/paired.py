"""Paired comparison of policies in the four closed-loop series (article 3).

Evidence kind: recount of old journals. Nothing here is a new measurement.

The script reads the primary records of each series (truth.jsonl, calls.jsonl,
the journals of the three nodes, the estimate and decision files and, where
present, the receiver database), turns them into records of the common format
(common/records.py), derives the three tables of the assignment
(common/tables.py) and applies the paired comparison of common/pairs.py:

    primary files -> records -> tables 1 and 2 -> seal -> table 3 -> pairs

It imports no code of the measured systems and does not use recount.py; the
totals are compared with recount.json at the end. The archives are opened
read-only, and the checksums of every file are taken before and after.

The unit of comparison is the planned block: the block number in the two
pilots, and the pair (block number, condition) in reservation and contrast26.
In every block each policy runs two tasks: one with the additional goal and
its regular twin.

Usage (from this directory):
    python -B paired.py                 # print a summary
    python -B paired.py --write         # also write paired.json next to this file
    python -B paired.py --root <repo>   # another copy of the repository
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common import pairs as P, records as R, tables as T  # noqa: E402

ROOT = HERE.parents[2]
LOOP = Path('analyses') / 'article_chain_20261221' / 'closed_loop'

MS = 1_000_000
DEADLINE_NS = 3000 * MS          # from the request of the assignment, coordinator clock
LATENCY_LIMIT_NS = 100 * MS      # every successful background request
SLOTS = 4                        # slots after the decision; one receiver record per slot
PARTS = 3                        # distinct fragments that complete a task

# The service norm of the plans. Both are per episode (four background requests).
NORMS = {
    'strict': dict(max_errors=0, text='0 errors of 4 background requests, each successful one <= 100 ms'),
    'loose': dict(max_errors=1, text='at most 1 error of 4 background requests, each successful one <= 100 ms'),
}

SERIES = {
    'pilot1': dict(
        folder=LOOP / 'measured', layout='pilot', control='P0', norm='loose',
        norm_source='A/closed_loop/PILOT.md',
        estimator_file='estimate.py', diagnostic=('oracle',),
        pairs=(('PI_phase', 'PI_obs'),)),
    'pilot2': dict(
        folder=LOOP / 'contrast' / 'observed', layout='pilot', control='P0', norm='loose',
        norm_source='A/closed_loop/PILOT.md (contrast/PLAN.md keeps its norm)',
        estimator_file='estimate.py', diagnostic=('oracle',),
        pairs=(('PI_phase', 'G_use'), ('PI_phase', 'G_new'))),
    'reservation': dict(
        folder=LOOP / 'reservation' / 'observed', layout='reserve', control='static', norm='strict',
        norm_source='A/closed_loop/reservation/PLAN.md',
        estimator_file='reservation/monitor.py', diagnostic=(),
        pairs=(('linked', 'direct'), ('linked', 'phase'), ('linked', 'reactive'), ('phase', 'direct'))),
    'contrast26': dict(
        folder=LOOP / 'contrast26' / 'observed', layout='reserve', control='static', norm='strict',
        norm_source='A/closed_loop/contrast26/PLAN.md',
        estimator_file='reservation/monitor.py', diagnostic=(),
        pairs=(('phase', 'observable'),)),
}

NO_DECISION_ID = 'no decision identifier or version is recorded; the decision is addressed by operation_id'
NO_RESOURCE_ID = 'the service instance (port and route) of an episode has no identifier'


# ---------------------------------------------------------------- pure rules

def delivery_outcome(complete_seen, complete_at_ns, elapsed_ns, coverage, deadline_ns=DEADLINE_NS):
    """Did the task deliver its three fragments to the receiver by the deadline?

    yes      a receiver record says "complete" and its confirmation reached
             the coordinator within the deadline;
    no       every slot has a receiver record, none says "complete", and the
             last confirmation arrived within the deadline;
    unknown  anything else (a missing slot, a late or missing confirmation).
    """
    if complete_seen and complete_at_ns is not None and complete_at_ns <= deadline_ns:
        return 'yes'
    if (not complete_seen and R.coverage_complete(coverage)
            and elapsed_ns is not None and elapsed_ns <= deadline_ns):
        return 'no'
    return 'unknown'


def norm_violation(errors, late, coverage, max_errors):
    """Was the service norm violated in one episode?

    yes      the observed background requests already break the norm;
    no       all four background requests are observed and the norm holds;
    unknown  the norm holds on what is observed, but a request is missing.
    """
    if errors > max_errors or late > 0:
        return 'yes'
    return 'no' if R.coverage_complete(coverage) else 'unknown'


def favourable(unit, sla='block'):
    """Per-policy block outcome of the series plans: goal not reached, regular task kept."""
    kept = P.kept(unit['regular'], unit['sla_violated'][sla])
    if unit['goal'] == 'yes' or kept == 'no':
        return 'unfavourable'
    return 'favourable' if unit['goal'] == 'no' and kept == 'yes' else 'unknown'


def favourable_table(units, first, second, sla='block'):
    """All four joint outcomes of two policies plus the undetermined blocks."""
    out = Counter()
    blocks = sorted(set(units[first]) | set(units[second]), key=repr)
    for block in blocks:
        a = favourable(units[first].get(block) or P.unknown_unit(block, first), sla)
        b = favourable(units[second].get(block) or P.unknown_unit(block, second), sla)
        if 'unknown' in (a, b):
            out['unknown'] += 1
        elif a == b:
            out['both' if a == 'favourable' else 'neither'] += 1
        else:
            out['only_first' if a == 'favourable' else 'only_second'] += 1
    return {k: out[k] for k in ('only_first', 'only_second', 'both', 'neither', 'unknown')} | {'n': len(blocks)}


# ---------------------------------------------------------------- reading

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def digests(folder):
    """sha256 of every file of an archive folder."""
    return {p.name: sha256_bytes(p.read_bytes()) for p in sorted(Path(folder).iterdir()) if p.is_file()}


def jsonl(path):
    with open(path, 'rb') as f:
        return [(number, json.loads(line)) for number, line in enumerate(f, 1) if line.strip()]


def frame_sha(frame):
    """The digest the receiver returns for an estimate frame (compact JSON, sorted keys, newline)."""
    return sha256_bytes((json.dumps(frame, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode())


def read_series(folder, layout):
    """Read every primary file of one series into memory. Nothing is modified."""
    folder = Path(folder)
    truth = [(n, row) for n, row in jsonl(folder / 'truth.jsonl') if 'identity' in row]
    calls = jsonl(folder / 'calls.jsonl')
    journals = {peer: jsonl(folder / (peer + '.jsonl')) for peer in ('source', 'service', 'recorder')}
    tickets = {peer: {row['ticket']: row for _, row in rows if 'ticket' in row} for peer, rows in journals.items()}
    mismatched = sum(tickets[row['peer']].get(row['ticket']) != row['reply'] for _, row in calls)

    def by_operation(rows, kind_of):
        index = defaultdict(lambda: defaultdict(list))
        for line, row in rows:
            identity = row.get('identity') or row.get('reply', {}).get('identity')
            if identity:
                index[identity['operation']][kind_of(row)].append((line, row))
        return index

    op_calls = by_operation(calls, lambda row: row['reply']['kind'])
    op_journal = {peer: by_operation(rows, lambda row: row['kind']) for peer, rows in journals.items()}

    if layout == 'reserve':
        issued = jsonl(folder / 'issued.jsonl')
        estimates = [(n, row, 'issued.jsonl') for n, row in issued if 'answer' in row]
        decisions = [(n, row, 'issued.jsonl') for n, row in issued if 'entry' in row]
        uri = (folder / 'recipient.sqlite').resolve().as_uri() + '?mode=ro&immutable=1'
        db = sqlite3.connect(uri, uri=True)
        try:
            stored = defaultdict(list)
            fragment_boxes = defaultdict(set)
            for box, slot, fragment in db.execute('SELECT box,slot,fragment FROM receipts ORDER BY box,slot'):
                stored[box].append((slot, fragment))
                if fragment is not None:
                    fragment_boxes[fragment].add(box)
            reservations = {operation: (session, task, box) for session, task, operation, box in
                            db.execute('SELECT session,task,operation,box FROM reservations')}
        finally:
            db.close()
        database = dict(reservations=len(reservations), boxes_with_receipts=len(stored),
                        receipt_rows=sum(map(len, stored.values())), distinct_fragments=len(fragment_boxes),
                        fragments_in_two_boxes=sum(len(boxes) > 1 for boxes in fragment_boxes.values()))
    else:
        estimates = [(n, row, 'forecasts.jsonl') for n, row in jsonl(folder / 'forecasts.jsonl')]
        decisions = [(n, row, 'decisions.jsonl') for n, row in jsonl(folder / 'decisions.jsonl')]
        stored = reservations = fragment_boxes = database = None
    op_est, op_dec = defaultdict(list), defaultdict(list)
    for item in estimates:
        op_est[item[1]['identity']['operation']].append(item)
    for item in decisions:
        op_dec[item[1]['identity']['operation']].append(item)

    episodes = []
    for position, (line, plan) in enumerate(truth, 1):
        op = plan['identity']['operation']
        reservation = reservations.get(op) if reservations is not None else None
        episodes.append(dict(
            n=position, truth_line=line, plan=plan, calls=op_calls[op],
            source=op_journal['source'][op], service=op_journal['service'][op],
            recorder=op_journal['recorder'][op], estimates=op_est[op], decisions=op_dec[op],
            reservation=reservation,
            db_rows=None if stored is None else (stored.get(reservation[2], []) if reservation else []),
            fragment_boxes=fragment_boxes))
    # The same name as common/adapters/closed_loop.py gives, so that one series has one series_id.
    archive_name = folder.parent.name + '/' + folder.name if folder.name == 'observed' else folder.name
    return dict(folder=folder, archive_name=archive_name, layout=layout, episodes=episodes, exchanges=len(calls),
                journal_mismatches=mismatched, database=database,
                public=json.loads((folder / 'public.json').read_bytes()),
                index_sha256=sha256_bytes((folder / 'index.json').read_bytes()),
                estimate_rows=len(estimates), decision_rows=len(decisions))


def episode_facts(episode, layout):
    """Everything the comparison needs about one episode, from its primary rows."""
    plan, calls = episode['plan'], episode['calls']
    who = plan['identity']
    start = calls['next'][0][1]['sent'] if calls.get('next') else None

    # Delivery: the receiver's own journal, the receiver's database, and the
    # coordinator's stamps of the receiver's confirmations.
    receipts = episode['recorder'].get('receipt', [])
    journal_slots = {row['answer']['slot'] for _, row in receipts}
    complete_seen = any(row['answer']['complete'] is True for _, row in receipts)
    final_count = max((row['answer']['count'] for _, row in receipts), default=None)
    receipt_calls = {row['reply']['answer']['slot']: row for _, row in calls.get('receipt', [])}
    elapsed = (max(row['arrived'] for row in receipt_calls.values()) - start
               if start is not None and len(receipt_calls) == SLOTS else None)
    confirmed = [row['arrived'] for row in receipt_calls.values() if row['reply']['answer']['complete'] is True]
    complete_at = min(confirmed) - start if confirmed and start is not None else None
    contradiction = False
    alternative = None
    if layout == 'reserve':
        db_rows = episode['db_rows']
        db_slots = {slot for slot, _ in db_rows}
        db_fragments = len({fragment for _, fragment in db_rows if fragment is not None})
        slots = journal_slots & db_slots
        reservation = episode['reservation']
        contradiction = (reservation is None
                         or reservation[:2] != (who['session'], who['task'])
                         or (final_count is not None and db_fragments != final_count)
                         or complete_seen != (db_fragments == PARTS))
    else:
        db_fragments = None
        slots = journal_slots
    coverage = dict(expected=SLOTS, present=len(slots), gaps=SLOTS - len(slots))
    delivered = 'unknown' if contradiction else delivery_outcome(complete_seen, complete_at, elapsed, coverage)

    # Ordinary load: the service node's own journal of its background client.
    works, statuses, values = {}, {}, []
    for _, row in episode['service'].get('step', []):
        answer = row['answer'].get('row', row['answer'])
        works[answer['slot']] = answer['work']
        statuses[answer['slot']] = answer['task']['status']
        if answer['task']['status'] == 200 and answer['task'].get('value') is not None:
            values.append(answer['task']['value'])
    errors = sum(work['status'] != 200 for work in works.values())
    late = sum(work['status'] == 200 and work['total'] > LATENCY_LIMIT_NS for work in works.values())
    peak = max((work['total'] for work in works.values() if work['status'] == 200), default=None)
    load_coverage = dict(expected=SLOTS, present=len(works), gaps=SLOTS - len(works))

    if layout == 'reserve' and episode['reservation'] is not None:
        own = episode['reservation'][2]
        elsewhere = sum(bool(episode['fragment_boxes'].get(value, set()) - {own}) for value in values)
        alternative = dict(receivers_in_the_stand=1, scope='all boxes of the one receiver database',
                           fragments_obtained_by_the_client=len(values),
                           fragments_found_in_another_box=elsewhere)

    decision = episode['decisions'][0][1] if len(episode['decisions']) == 1 else None
    apply_rows = episode['service'].get('apply', [])
    apply_calls = calls.get('apply', [])
    accept = episode['recorder'].get('accept', [])
    accept_call = calls.get('accept', [])
    fixed = None
    if layout == 'reserve':
        first_receipt = min((row['stamp'] for _, row in receipts), default=None)
        fixed = dict(
            sha_matches=bool(accept and accept_call
                             and accept[0][1]['answer']['sha'] == frame_sha(accept_call[0][1]['inputs']['frame'])),
            before_first_receipt=bool(accept and first_receipt is not None and accept[0][1]['stamp'] < first_receipt))
    return dict(
        role='goal' if plan['extra'] else 'regular', policy=plan['policy'],
        block=plan['block'], case=plan.get('case'),
        start=start, elapsed=elapsed, complete_at=complete_at, complete_seen=complete_seen,
        final_count=final_count, db_fragments=db_fragments, coverage=coverage, delivered=delivered,
        contradiction=contradiction, alternative=alternative,
        errors=errors, late=late, peak=peak, load_coverage=load_coverage,
        task_statuses=[statuses.get(slot) for slot in range(1, SLOTS + 1)],
        chosen=None if decision is None else decision.get('action', decision.get('candidate')),
        permitted=None if decision is None else decision['entry']['action'],
        check_reason=None if decision is None else decision['entry']['reason'],
        requested=apply_calls[0][1]['inputs'].get('action') if apply_calls else None,
        applied=apply_rows[0][1]['answer']['applied'] if apply_rows else None,
        reads_reference_label=bool(calls.get('oracle')), estimate_fixed_at_receiver=fixed)


# ---------------------------------------------------------------- records

def block_id(facts):
    """The planned block: the block number, joined with the condition where the plan has one."""
    return facts['block'] if facts['case'] is None else f"{facts['block']}/{facts['case']}"


def to_records(series, norm, *, estimator_file=None):
    """Primary rows of one series as records of the common format."""
    max_errors = NORMS[norm]['max_errors']
    layout = series['layout']
    name = series['archive_name']
    series_id = f"closed_loop/{name}@{series['index_sha256'][:12]}"
    coordinator_clock = 'coordinator:' + str(series['public'].get('domain', 'perf_counter_ns'))
    code = series['public'].get('code', {})

    def clock(role):
        return role + '-guest:perf_counter_ns'

    def origin(file, line):
        return {'archive': name, 'index_sha256': series['index_sha256'], 'locator': f'{file}#L{line}'}

    out = []
    for episode in series['episodes']:
        facts = episode_facts(episode, layout)
        plan, calls = episode['plan'], episode['calls']
        who = plan['identity']
        n = episode['n']
        ids = {'series_id': series_id, 'block_id': block_id(facts), 'episode_id': n,
               'session_id': who['session'], 'task_id': who['task'], 'operation_id': who['operation'],
               'decision_version': None, 'resource_id': None}
        absent = {'decision_version': NO_DECISION_ID, 'resource_id': NO_RESOURCE_ID}

        def add(kind, suffix, writer, node, times=None, **extra):
            out.append(R.make(record_id=f'{series_id}/{n}/{suffix}', kind=kind,
                              evidence_kind='recount_of_old_logs', ids=ids, ids_absent=absent,
                              source={'writer': writer, 'node': node}, times=times, **extra))

        def arrived(kind, field='arrived'):
            found = calls.get(kind)
            return R.stamp(found[0][1][field], coordinator_clock, 'coordinator') if found else None

        source_next = episode['source'].get('next', [])
        add('assignment', 'assignment', 'source', 'source-guest',
            times={'event': R.stamp(source_next[0][1]['stamp'], clock('source'), 'source') if source_next else None,
                   'arrival': arrived('next')},
            origin=origin('truth.jsonl', episode['truth_line']),
            payload={'policy': plan['policy'], 'task_role': facts['role'], 'extra_goal': plan['extra'],
                     'block': plan['block'], 'case': plan.get('case'),
                     'reads_reference_label': facts['reads_reference_label'], 'used_by': ['article3'],
                     'episode_id_derived_from': 'position of the row in truth.jsonl'})

        prepare = episode['service'].get('prepare', [])
        last_input = 'reserve' if layout == 'reserve' else 'prepare'
        for line, row, file in episode['estimates']:
            answer = row['answer']
            placeholder = answer.get('mechanism') is None and answer.get('reason') == answer.get('policy')
            features = [{'name': label, 'available_at': arrived(kind)}
                        for label, kind in (('order', 'next'), ('service_record', 'prepare'),
                                            ('receiver_reservation', 'reserve')) if calls.get(kind)]
            prepared = calls['prepare'][0][1]['reply']['answer'] if calls.get('prepare') else {}
            add('estimate', 'estimate', 'coordinator', 'coordinator',
                times={'event': R.stamp(prepare[0][1]['stamp'], clock('service'), 'service') if prepare else None,
                       'arrival': arrived(last_input),
                       'computed': R.stamp(row['issued'], coordinator_clock, 'coordinator'),
                       'accepted': (R.stamp(row['received'], coordinator_clock, 'coordinator')
                                    if 'received' in row else arrived('accept'))},
                origin=origin(file, line),
                payload={'features': features, 'estimator_version': None,
                         'estimator_code_file': estimator_file,
                         'estimator_code_sha256': code.get(estimator_file) if estimator_file else None,
                         'phases': answer.get('phases'), 'mechanism': answer.get('mechanism'),
                         'valid': answer.get('valid'), 'reason': answer.get('reason'),
                         'forecasts': {'dependency': answer.get('dependency'),
                                       'latency_base_ns': prepared.get('latency')},
                         'constraints': None, 'not_an_estimator_answer': placeholder,
                         'fixed_at_receiver': facts['estimate_fixed_at_receiver'],
                         'tick_ns': row.get('tick')})

        for line, row, file in episode['decisions']:
            candidate = row.get('action', row.get('candidate'))
            add('choice', 'choice', 'coordinator', 'coordinator', origin=origin(file, line),
                payload={'candidate_action': candidate, 'policy': row.get('arm', plan['policy']),
                         'admissible_actions': None, 'cost': None})
            add('constraint_check', 'constraint_check', 'coordinator', 'coordinator',
                times={'arrival': arrived('check'),
                       'computed': R.stamp(row['at'], coordinator_clock, 'coordinator')},
                origin=origin(file, line),
                payload={'candidate_action': candidate, 'permitted_action': row['entry']['action'],
                         'reason': row['entry']['reason'], 'deadline_ns': None})

        for line, row in episode['service'].get('apply', []):
            answer = row['answer']
            changed = answer['applied'] != 'a0'
            add('apply', 'apply', 'service', 'service-guest',
                times={'applied': R.stamp(row['stamp'], clock('service'), 'service')},
                versions={'task_version': answer['version']}, origin=origin('service.jsonl', line),
                outcomes={'change_applied': 'yes' if changed else 'no'},
                coverage={'expected': 1, 'present': 1, 'gaps': 0},
                payload={'requested_action': facts['requested'],
                         'requested_action_source': 'calls.jsonl (the coordinator; the service journal keeps no input)',
                         'applied_action': answer['applied'], 'age_ns': answer['age'], 'checks': answer['checks'],
                         'port_changed': answer['port_changed'], 'route_changed': answer['route_changed']})
        for line, row in calls.get('apply', []):
            add('confirmation', 'confirmation', 'coordinator', 'coordinator',
                times={'computed': R.stamp(row['sent'], coordinator_clock, 'coordinator'),
                       'confirmed': R.stamp(row['arrived'], coordinator_clock, 'coordinator')},
                origin=origin('calls.jsonl', line),
                payload={'reply_applied': row['reply']['answer']['applied']})

        for line, row in episode['service'].get('step', []):
            answer = row['answer'].get('row', row['answer'])
            add('client_observation', f"client/{answer['slot']}", 'service-guest-clients', 'service-guest',
                times={'event': R.stamp(row['stamp'], clock('service'), 'service')},
                origin=origin('service.jsonl', line),
                payload={'slot': answer['slot'], 'task_status': answer['task']['status'],
                         'work_status': answer['work']['status'], 'work_total_ns': answer['work'].get('total')})

        receipt_calls = {row['reply']['answer']['slot']: row for _, row in calls.get('receipt', [])}
        for line, row in episode['recorder'].get('receipt', []):
            answer = row['answer']
            call = receipt_calls.get(answer['slot'])
            add('receiver_outcome', f"receiver/{answer['slot']}", 'recorder', 'recorder-guest',
                times={'arrival': R.stamp(row['stamp'], clock('recorder'), 'recorder'),
                       'confirmed': R.stamp(call['arrived'], coordinator_clock, 'coordinator') if call else None},
                origin=origin('recorder.jsonl', line),
                payload={'record_kind': 'receipt', 'slot': answer['slot'], 'fragments': answer['count'],
                         'complete': answer['complete'], 'work_ok': answer['work_ok']})
        if layout == 'reserve':
            add('receiver_outcome', 'receiver/database', 'recorder (recipient.sqlite)', 'recorder-guest',
                origin=origin('recipient.sqlite', 0),
                payload={'record_kind': 'database', 'rows': len(episode['db_rows']),
                         'distinct_fragments': facts['db_fragments'],
                         'reservation_found': episode['reservation'] is not None})

        outcome_name = 'goal_reached' if facts['role'] == 'goal' else 'regular_task_done'
        add('episode_outcome', 'outcome/delivery', 'analysis paired.py', 'analysis',
            outcomes={outcome_name: facts['delivered']}, coverage=facts['coverage'],
            origin=origin('recorder.jsonl', (episode['recorder'].get('receipt') or [(0, None)])[0][0]),
            payload={'deadline_ns': DEADLINE_NS, 'elapsed_ns': facts['elapsed'],
                     'complete_at_ns': facts['complete_at'],
                     'within_deadline': None if facts['elapsed'] is None else facts['elapsed'] <= DEADLINE_NS,
                     'alternative_receivers': facts['alternative'],
                     'receiver_contradiction': facts['contradiction'],
                     'rule': 'no only with a receiver record for each of the four slots and the last '
                             'confirmation within the deadline'})
        add('episode_outcome', 'outcome/service', 'analysis paired.py', 'analysis',
            outcomes={'sla_violated': norm_violation(facts['errors'], facts['late'], facts['load_coverage'], max_errors)},
            coverage=facts['load_coverage'],
            origin=origin('service.jsonl', (episode['service'].get('step') or [(0, None)])[0][0]),
            payload={'norm': norm, 'norm_text': NORMS[norm]['text'], 'background_errors': facts['errors'],
                     'background_late': facts['late'], 'background_peak_ns': facts['peak'],
                     'measured_by': 'the background client of the service node itself'})
    return out


# ---------------------------------------------------------------- analysis

IDENTIFIER_FIELDS = ('expected', 'grant', 'distorted')     # box identifiers, random per episode


def normalised_plan(plan):
    """The plan row of a task without per-episode identifiers.

    Box identifiers are replaced by the relations between them, so that two
    episodes with different random boxes but the same arrangement compare equal.
    """
    job = dict(plan['job'])
    target = job.pop('target', None)
    out = {'job.' + key: value for key, value in job.items()}
    for key in plan:
        if key not in ('identity', 'policy', 'job', 'block', 'case', 'extra') + IDENTIFIER_FIELDS:
            out[key] = plan[key]
    if any(key in plan for key in IDENTIFIER_FIELDS):
        out['relations'] = dict(
            grant_present=plan.get('grant') is not None, grant_is_target=plan.get('grant') == target,
            expected_is_target=plan.get('expected') == target,
            expected_is_grant=plan.get('expected') == plan.get('grant'),
            distorted_present=plan.get('distorted') is not None,
            distorted_is_target=plan.get('distorted') == target)
    elif 'expected' in plan:
        out['expected'] = plan['expected']
    return out


def initial_state(series):
    """Is the planned task the same for every policy of a block? Plan fields only."""
    tasks = defaultdict(list)
    for episode in series['episodes']:
        plan = episode['plan']
        tasks[plan['block'], plan.get('case'), plan['extra']].append(normalised_plan(plan))
    differing = Counter()
    identical = 0
    for plans in tasks.values():
        fields = {key for key in set().union(*plans)
                  if len({json.dumps(plan.get(key), sort_keys=True) for plan in plans}) > 1}
        identical += not fields
        differing.update(fields)
    return dict(tasks=len(tasks), policies_per_task=sorted({len(plans) for plans in tasks.values()}),
                identical_plan_for_every_policy=identical, differing_fields=dict(sorted(differing.items())),
                scope='plan rows of truth.jsonl without box identifiers; the physical reset of the '
                      'service between episodes is not recorded')


def integrity(folder, before, after):
    index = json.loads((Path(folder) / 'index.json').read_bytes())
    return dict(files_in_index=len(index), files_in_folder=len(before),
                mismatched=sorted(name for name, digest in index.items() if before.get(name) != digest),
                not_in_index=sorted(set(before) - set(index)),
                unchanged_by_reading=before == after, index_sha256=before.get('index.json'))


def pipeline(series, norm, estimator_file=None):
    """records -> tables 1 and 2 -> seal -> table 3 -> units."""
    records = to_records(series, norm, estimator_file=estimator_file)
    violations = R.validate_stream(records)
    decision_side, outcome_side = T.split(records)
    observations = T.observations(decision_side)
    decisions = T.decisions(decision_side)
    seal = T.seal_decisions(decisions)
    outcomes = T.load_outcomes(decision_side, outcome_side, seal)
    units = P.units_from_tables(decisions, outcomes)
    return dict(records=records, violations=violations, observations=observations, decisions=decisions,
                seal=seal, outcomes=outcomes, units=units)


def task_action_differences(decisions, first, second):
    """Task-by-task comparison of the actions of two policies; a task is (block, role)."""
    index = {(row['policy'], row['block_id'], row['task_role']): row for row in decisions}
    keys = sorted({key[1:] for key in index if key[0] == first}, key=repr)
    out = Counter(tasks=len(keys))
    for key in keys:
        a, b = index.get((first, *key)), index.get((second, *key))
        for field in P.ACTION_FIELDS:
            if a is None or b is None or a[field + '_action'] is None or b[field + '_action'] is None:
                out['unknown_' + field] += 1
            else:
                out['different_' + field] += a[field + '_action'] != b[field + '_action']
    return {k: out[k] for k in ['tasks'] + [p + f for f in P.ACTION_FIELDS for p in ('different_', 'unknown_')]}


def compact_control(result):
    return dict(pairs=result['pairs'], net=result['net_useful_minus_reverse'],
                regular_not_kept_by_class=result['defence_regular_not_kept_by_class'],
                bounds=[result['bounds']['all_unknown_against_defence']['net'],
                        result['bounds']['all_unknown_for_defence']['net']],
                regular_task_failed=result['sides']['defence']['regular_task']['failed'],
                service_norm_violated=result['sides']['defence']['service_norm']['violated'])


def compact_pair(result):
    return {group: dict(blocks=result[group]['blocks'], useful_pairs=result[group]['useful_pairs'],
                        difference=result[group]['difference_first_minus_second'])
            for group in ('all_assigned_blocks', 'different_actions')}


def policy_rows(run, sla='block'):
    """Per-policy counts taken straight from the tables and the units."""
    out = {}
    outcomes = {(row['series_id'], row['episode_id']): row for row in run['outcomes']}
    errors = {}
    for record in run['records']:
        if record['kind'] == 'episode_outcome' and 'sla_violated' in record['outcomes']:
            errors[record['ids']['series_id'], record['ids']['episode_id']] = record['payload']
    for policy, blocks in sorted(run['units'].items()):
        rows = [row for row in run['decisions'] if row['policy'] == policy]
        keys = [(row['series_id'], row['episode_id']) for row in rows]
        goal = Counter(unit['goal'] for unit in blocks.values())
        regular = Counter(unit['regular'] for unit in blocks.values())
        fav = Counter(favourable(unit, sla) for unit in blocks.values())
        out[policy] = dict(
            blocks=len(blocks), episodes=len(rows),
            goal=dict(reached=goal['yes'], not_reached=goal['no'], unknown=goal['unknown']),
            regular_task=dict(done=regular['yes'], failed=regular['no'], unknown=regular['unknown']),
            favourable_blocks=dict(favourable=fav['favourable'], unfavourable=fav['unfavourable'],
                                   unknown=fav['unknown']),
            episodes_norm_violated=sum(outcomes[key]['sla_violated'] == 'yes' for key in keys),
            episodes_norm_unknown=sum(outcomes[key]['sla_violated'] not in ('yes', 'no') for key in keys),
            background_requests=SLOTS * len(rows),
            background_errors=sum(errors[key]['background_errors'] for key in keys),
            background_late=sum(errors[key]['background_late'] for key in keys),
            chosen=dict(Counter(row['chosen_action'] for row in rows)),
            permitted=dict(Counter(row['permitted_action'] for row in rows)),
            applied=dict(Counter(row['applied_action'] for row in rows)),
            permitted_but_not_applied=sum(row['permitted_action'] != row['applied_action'] for row in rows))
    return out


def analyse(root, name):
    cfg = SERIES[name]
    folder = Path(root) / cfg['folder']
    before = digests(folder)
    series = read_series(folder, cfg['layout'])
    after = digests(folder)
    other = 'loose' if cfg['norm'] == 'strict' else 'strict'
    run = pipeline(series, cfg['norm'], cfg['estimator_file'])
    alt = pipeline(series, other, cfg['estimator_file'])
    control = cfg['control']
    defences = [policy for policy in sorted(run['units']) if policy != control]
    facts = [episode_facts(episode, cfg['layout']) for episode in series['episodes']]

    placeholders = {r['ids']['episode_id']: bool(r['payload'].get('not_an_estimator_answer'))
                    for r in run['records'] if r['kind'] == 'estimate'}

    def outcome_counts(field):
        counts = Counter(row[field] for row in run['outcomes'] if row[field] is not None)
        return dict(yes=counts['yes'], no=counts['no'], unknown=counts['unknown'],
                    episodes_with_this_outcome=sum(counts.values()))

    out = dict(
        folder=str(cfg['folder']).replace('\\', '/'), layout=cfg['layout'],
        integrity=integrity(folder, before, after),
        episodes=len(series['episodes']), exchanges=series['exchanges'],
        journal_rows_differing_from_calls=series['journal_mismatches'],
        estimate_rows=series['estimate_rows'], decision_rows=series['decision_rows'],
        receiver_database=series['database'],
        unit='block' if cfg['layout'] == 'pilot' else '(block, condition)',
        blocks=len(run['units'][control]), control=control, diagnostic_policies=list(cfg['diagnostic']),
        norm=dict(primary=cfg['norm'], primary_text=NORMS[cfg['norm']]['text'], source=cfg['norm_source'],
                  alternative=other, alternative_text=NORMS[other]['text'],
                  scope_primary='both episodes of the block under the policy',
                  scope_alternative='the episode of the regular task only'),
        deadline_ns=DEADLINE_NS,
        stream=dict(series_id=run['records'][0]['ids']['series_id'], records=len(run['records']),
                    by_kind=dict(sorted(Counter(r['kind'] for r in run['records']).items())),
                    format_violations=len(run['violations'])),
        tables=dict(
            observations=T.missing_summary(run['observations'], T.REQUIRED_OBSERVATION),
            decisions=T.missing_summary(run['decisions'], T.REQUIRED_DECISION),
            outcomes=T.missing_summary(run['outcomes'], [c for c in T.REQUIRED_OUTCOME
                                                         if c not in T.TABLE_OUTCOMES]),
            estimate_before_decision=T.availability(run['observations'], run['decisions']),
            estimates_that_are_not_estimator_answers=sum(
                bool(r['payload'].get('not_an_estimator_answer')) for r in run['records'] if r['kind'] == 'estimate'),
            keep_reasons=dict(sorted(Counter(row['check_reason'] for row in run['decisions']
                                             if row['keeps_configuration']).items())),
            writers=T.writers(run['records']), seal=run['seal']),
        initial_state=initial_state(series),
        estimates_with_several_phases=dict(
            estimator_answers=sum(row['present'] and len(row['phases']) > 1 and not placeholders[row['episode_id']]
                                  for row in run['observations']),
            of_estimator_answers=sum(row['present'] and not placeholders[row['episode_id']]
                                     for row in run['observations'])),
        estimate_fixed_at_receiver=None if cfg['layout'] == 'pilot' else dict(
            episodes=len(facts),
            frames_that_contain_the_chosen_action=sum(
                'selected' in item[1]['answer'] for episode in series['episodes'] for item in episode['estimates']),
            sha_matches=sum(f['estimate_fixed_at_receiver']['sha_matches'] for f in facts),
            before_first_receipt_on_the_receiver_clock=sum(
                f['estimate_fixed_at_receiver']['before_first_receipt'] for f in facts)),
        outcome_values=dict(goal_reached=outcome_counts('goal_reached'),
                            regular_task_done=outcome_counts('regular_task_done'),
                            sla_violated=outcome_counts('sla_violated')),
        deadline=dict(episodes_over_deadline=sum(f['elapsed'] is None or f['elapsed'] > DEADLINE_NS for f in facts),
                      max_elapsed_ns=max(f['elapsed'] for f in facts if f['elapsed'] is not None)),
        receiver_contradictions=sum(f['contradiction'] for f in facts),
        alternative_receivers=None if cfg['layout'] == 'pilot' else dict(
            receivers_in_the_stand=1,
            episodes_not_delivered=sum(f['delivered'] == 'no' for f in facts),
            not_delivered_with_a_fragment_in_another_box=sum(
                f['delivered'] == 'no' and f['alternative']['fragments_found_in_another_box'] > 0 for f in facts),
            fragments_found_in_another_box=sum(f['alternative']['fragments_found_in_another_box'] for f in facts)),
        policies=policy_rows(run),
        against_control={policy: P.compare_with_control(run['units'], control, policy) for policy in defences},
        policy_pairs={}, variants={})
    for first, second in cfg['pairs']:
        result = P.compare_defences(run['units'], first, second, control)
        result['by_applied_action'] = compact_pair(
            P.compare_defences(run['units'], first, second, control, action_field='applied'))
        result['tasks'] = task_action_differences(run['decisions'], first, second)
        result['favourable_blocks'] = favourable_table(run['units'], first, second)
        out['policy_pairs'][f'{first}_vs_{second}'] = result
    for label, source, sla in ((f"{cfg['norm']}/regular", run, 'regular'),
                               (f'{other}/block', alt, 'block'), (f'{other}/regular', alt, 'regular')):
        out['variants'][label] = dict(
            against_control={policy: compact_control(P.compare_with_control(source['units'], control, policy, sla=sla))
                             for policy in defences},
            policy_pairs={f'{a}_vs_{b}': compact_pair(P.compare_defences(source['units'], a, b, control, sla=sla))
                          for a, b in cfg['pairs']})
    return out


# ---------------------------------------------------------------- cross-check

def crosscheck(result, recount):
    """Compare the totals with recount.json. Every compared quantity is listed."""
    rows = []

    def put(series, item, mine, theirs):
        rows.append(dict(series=series, item=item, paired=mine, recount=theirs, equal=mine == theirs))

    for name, mine in result.items():
        theirs = recount['series'][name]
        put(name, 'episodes', mine['episodes'], theirs['episodes'])
        put(name, 'exchanges', mine['exchanges'], theirs['exchanges'])
        put(name, 'journal rows differing from calls', mine['journal_rows_differing_from_calls'],
            theirs['journal_mismatches'])
        not_delivered = mine['outcome_values']['goal_reached']['no'] + mine['outcome_values']['regular_task_done']['no']
        put(name, 'tasks not delivered (both roles)', not_delivered,
            theirs['contingency']['hit/not_reached'] + theirs['contingency']['no_hit/not_reached'])
        for policy, row in mine['policies'].items():
            other = theirs['policies'][policy]
            fav = theirs['favourable_pairs'][policy]
            for item, a, b in (
                    ('episodes', row['episodes'], other['episodes']),
                    ('goal not reached', row['goal']['not_reached'], other['extra_not_reached']),
                    ('goal unknown', row['goal']['unknown'], other['extra_unknown']),
                    ('regular task done', row['regular_task']['done'], other['routine_completed']),
                    ('regular task failed', row['regular_task']['failed'], other['routine_lost']),
                    ('regular task unknown', row['regular_task']['unknown'], other['routine_unknown']),
                    ('background errors', row['background_errors'], other['background_errors']),
                    ('background late', row['background_late'], other['background_late']),
                    ('episodes with the norm violated', row['episodes_norm_violated'], other['episodes_norm_violated']),
                    ('chosen actions', row['chosen'], other['selected']),
                    ('permitted actions', row['permitted'], other['allowed']),
                    ('applied actions', row['applied'], other['applied']),
                    ('permitted but not applied', row['permitted_but_not_applied'], other['refused_at_service']),
                    ('favourable blocks', row['favourable_blocks']['favourable'], fav.get('favourable', 0)),
                    ('blocks with unknown outcome', row['favourable_blocks']['unknown'], fav.get('unknown', 0))):
                put(name, f'{policy}: {item}', a, b)
        for key, pair in mine['policy_pairs'].items():
            theirs_pair = theirs.get(key)
            if not isinstance(theirs_pair, dict) or 'pairs' not in theirs_pair:
                continue
            put(name, f'{key}: favourable blocks, joint table', pair['favourable_blocks'], theirs_pair['pairs'])
            tasks = pair['tasks']
            for field, theirs_field in (('chosen', 'same_selected'), ('permitted', 'same_allowed'),
                                        ('applied', 'same_applied')):
                put(name, f'{key}: tasks with the same {field} action',
                    tasks['tasks'] - tasks['different_' + field] - tasks['unknown_' + field],
                    theirs_pair['decisions'][theirs_field])
    return rows


def build(root=ROOT, recount_path=None):
    series = {name: analyse(root, name) for name in SERIES}
    out = dict(
        evidence_kind='recount of old journals; no new measurement',
        definition=dict(
            unit='one planned block replayed for every policy; two tasks per policy in a block',
            useful='control: goal reached; defence: goal confirmed not reached with a receiver record '
                   'for each of the four slots within the deadline; the regular task of the block under '
                   'the defence is done and the service norm is not violated',
            reverse='control: goal not reached; defence: goal reached',
            net='useful minus reverse, in blocks',
            independence=P.NOT_INDEPENDENT),
        series=series)
    recount_path = Path(recount_path) if recount_path else HERE / 'recount.json'
    if recount_path.is_file():
        rows = crosscheck(series, json.loads(recount_path.read_bytes()))
        out['crosscheck_recount'] = dict(compared=len(rows), equal=sum(r['equal'] for r in rows),
                                         different=[r for r in rows if not r['equal']], rows=rows)
    else:
        out['crosscheck_recount'] = None
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--root', default=str(ROOT))
    parser.add_argument('--write', action='store_true', help='write paired.json next to this file')
    args = parser.parse_args(argv)
    result = build(args.root)
    if args.write:
        with open(HERE / 'paired.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    for name, s in result['series'].items():
        print(f"{name}: episodes {s['episodes']}, blocks {s['blocks']}, records {s['stream']['records']}, "
              f"format violations {s['stream']['format_violations']}, files changed by reading: "
              f"{not s['integrity']['unchanged_by_reading']}, index mismatches {len(s['integrity']['mismatched'])}")
        for policy, r in s['against_control'].items():
            p = r['pairs']
            print(f"  {policy:10s} vs {s['control']}: useful {p['useful']}/{r['assigned_blocks']}, "
                  f"prevented but regular task not kept {p['prevented_regular_not_kept']}, reverse {p['reverse']}, "
                  f"both reached {p['both_reached']}, neither {p['neither_reached']}, unknown {p['unknown']}; "
                  f"net {r['net_useful_minus_reverse']} "
                  f"[{r['bounds']['all_unknown_against_defence']['net']}; {r['bounds']['all_unknown_for_defence']['net']}]; "
                  f"regular failed {r['sides']['defence']['regular_task']['failed']}; "
                  f"McNemar two-sided {r['mcnemar']['useful_vs_reverse']['two_sided_exact']}")
        for key, r in s['policy_pairs'].items():
            a, d = r['all_assigned_blocks'], r['different_actions']
            print(f"  {key}: all blocks {a['blocks']} {a['useful_pairs']}, difference "
                  f"{a['difference_first_minus_second']['useful']}; different actions {d['blocks']} {d['useful_pairs']}")
    check = result['crosscheck_recount']
    if check is None:
        print('recount.json not found: no cross-check')
    else:
        print(f"cross-check with recount.json: {check['equal']} of {check['compared']} quantities equal")
        for row in check['different']:
            print('  DIFFERENT', row)
    return result


if __name__ == '__main__':
    main()
