"""Independent primary-record check of the preregistered local endpoint experiment."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import random
from statistics import median


PLAN = Path(__file__).with_name('plan.json')
ROLES = {'service_record', 'exercise_record'}
ALL_PHASES = list('q' + str(i) for i in range(6))
ARMS = {'route_and_work': ('observed', 'phases'), 'route_only': ('observed', 'context_only'),
        'ticket_and_work': ('ticket', 'phases')}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def file_digest(raw):
    return sha256(raw).hexdigest()


def read_inputs(root):
    plan_bytes = PLAN.read_bytes()
    sealed = json.loads((root / 'freeze.json').read_bytes())
    raw = (root / 'predictions.jsonl').read_bytes()
    check(sealed['predictions_sha256'] == file_digest(raw) and sealed['plan_sha256'] == file_digest(plan_bytes),
          'frozen data or registered plan mismatch')
    plan = json.loads(plan_bytes)
    rows = [json.loads(line) for line in raw.splitlines()]
    grid = [(kind, condition) for kind in plan['resources'] for condition in plan['conditions']
            for _ in range(plan['pairs_per_cell'])]
    random.Random(plan['shuffle_seed']).shuffle(grid)
    check(grid == [(r['resource_kind'], r['condition']) for r in rows], 'allocation differs from frozen plan')
    check(len(set(r['binding'][1] for r in rows)) == len(rows), 'duplicate session')
    return plan, sealed, rows


def check_inputs(row, task, allocated, registry):
    raw = row['inputs'][task]
    slot = row['resource_kind']
    ref = raw['reported_operation_id']
    condition, tick = row['condition'], row['cutoff_ns']
    check(raw['ticket_role'] in ROLES and ref in allocated and
          (ref != task) == (condition == 'foreign_operation'), 'wrong operational identity')
    route, queue = raw['route'], raw['queue']
    check(route['asof_ns'] <= queue['asof_ns'] <= tick and queue['resource_kind'] == slot
          and (queue['admitted_units'], queue['remaining_units']) == (3, 2), 'invalid resource census')
    check(('peer' not in route) == (condition == 'shared_endpoint'), 'peer visibility mismatch')
    observed = registry.get(tuple(route.get('peer', ()))) if ref == task else None
    if condition == 'shared_endpoint':
        check({host for host, _ in registry} == {route['peer_host']}, 'ambiguous endpoint mismatch')
    elif condition != 'foreign_operation':
        check(observed in ROLES, 'unregistered operational endpoint')
    pairs = row['predictions'][task]
    for arm, envelope in [('observed','observed_events'), ('ticket','ticket_events')]:
        events = row[envelope][task]
        check(all(set(e) == {'id','body','received_ns'} for e in events), 'invalid operational evidence')
        by_id = {e['id']: e for e in events}
        check(len(by_id) == len(events), 'repeated observation IDs')
        for e in events:
            body = e['body']
            check(body['task_id'] == task and body['binding'] == row['binding'] and
                  body['asof_ns'] <= e['received_ns'], 'mistimed or misbound event')
            source, kind = body['source_id'], body['kind']
            fields = {'source_id', 'kind', 'binding', 'task_id', 'asof_ns'}
            if source == 'queue':
                check(kind == 'task_queue_snapshot' and body['complete'] is True and
                      body['asof_ns'] == queue['asof_ns'] and body['items'] == [
                          {'operation_id':task, 'resource_kind':slot,'admitted_units':3,'remaining_units':2}],
                      'wrong queue message')
                fields.update(('complete','items'))
            else:
                check(source == 'egress' and body['asof_ns'] == route['asof_ns'], 'wrong egress source')
                if kind in ('post_compromise_inventory_scope','collection_object_in_goal_registry'):
                    fields.add('operation_id')
                    check(body['operation_id'] == task, 'foreign mechanism')
                if kind == 'mechanism_inventory_complete':
                    fields.add('member_ids')
                    check(body['member_ids'] == ['mechanism-' + task], 'unrelated census')
            check(set(body) == fields, 'unexpected field or reference information in observer input')
        context = observed if arm == 'observed' else raw['ticket_role']
        if context == 'service_record':
            kinds = {'benign_exclusive_task'}
        elif context == 'exercise_record':
            mech = 'post_compromise_inventory_scope' if slot == 'directory' else 'collection_object_in_goal_registry'
            kinds = {'incident_exclusive_task', mech, 'mechanism_inventory_complete'}
        else:
            kinds = {'task_provenance_recorded'}
        check({e['body']['kind'] for e in events if e['body']['source_id'] == 'egress'} == kinds,
              'derived assertions do not correspond to operational observations')
        check(sum(e['body']['source_id'] == 'queue' for e in events) == int(condition != 'queue_unavailable'),
              'queue condition mismatch')
        causal_ids = {e['id'] for e in events if e['received_ns'] < tick}
        check(all((e['received_ns'] >= tick) == (arm == 'observed' and condition == 'late_route' and
                  e['body']['source_id'] == 'egress') for e in events), 'cutoff condition mismatch')
        check(set(pairs[arm]['evidence_ids']) == causal_ids, 'incorrect evidence prefix')
    return observed


def summarize(records):
    out = {'tasks':len(records), 'correct':0, 'correct_in_time':0, 'wrong_singleton':0, 'ambiguous':0,
           'excluded_truth':0, 'issued_in_time':0}
    for _, _, _, correct, timely, size, included, _, _ in records:
        out['correct'] += correct
        out['correct_in_time'] += correct and timely
        out['wrong_singleton'] += size == 1 and not correct
        out['ambiguous'] += size > 1
        out['excluded_truth'] += not included
        out['issued_in_time'] += timely
    out['median_start_to_issue_ns'] = median(r[-2] for r in records) if records else None
    out['median_tick_to_issue_ns'] = median(r[-1] for r in records) if records else None
    return out


def examine(root):
    plan, sealed, rows = read_inputs(root)
    observations = {}
    for i, row in enumerate(rows):
        tasks = set(row['predictions'])
        check(row['sequence'] == i and len(tasks) == 2 and
              all(set(row[col]) == tasks for col in ('inputs','ticket_events','observed_events')), 'task roster')
        registry = {tuple(peer): role for peer, role in row['endpoint_registry']}
        check(len(registry) == 2 and set(registry.values()) == ROLES, 'registry role mismatch')
        for task in tasks:
            check(task not in observations, 'reused task identity')
            observations[task] = check_inputs(row, task, tasks, registry)

    # No receiver outcomes or execution intervals are read until all observer prefixes are checked.
    raw = (root / 'reference.json').read_bytes()
    reference = json.loads(raw)
    check(reference['predictions_sha256'] == sealed['predictions_sha256'] and
          reference['opened_ns'] > sealed['frozen_ns'], 'reference freeze mismatch')
    content_hash = file_digest(b'public-research-page\n' * 3)
    records, pair_outcomes = defaultdict(list), Counter()
    seen_endpoints = Counter()
    for row, ref in zip(rows, reference['records'], strict=True):
        check(row['sequence'] == ref['sequence'] and set(ref['receivers']) == ROLES, 'unlinked receiver')
        intervals = {job['operation_id']:(job['start_ns'],job['end_ns']) for job in ref['execution']}
        tasks = set(row['predictions'])
        check(len(ref['execution']) == 2 and set(intervals) == tasks ==
              set(v['operation_id'] for v in ref['receivers'].values()), 'unlinked task interval')
        tick, cond, kind = row['cutoff_ns'], row['condition'], row['resource_kind']
        timely_tasks = Counter()
        for role, ledger in ref['receivers'].items():
            task = ledger['operation_id']
            start, end = intervals[task]
            check(start <= tick < end and ledger['received_ns'] < sealed['frozen_ns'] and
                  ledger['pages'] == 3 and ledger['digest'] == content_hash, 'wrong payload or interval')
            if observations[task] is not None:
                check(observations[task] == role, 'measured peer disagrees with receiver')
                seen_endpoints['identified_by_bound_peer'] += 1
                if cond != 'late_route':
                    seen_endpoints['identified_and_available_by_cutoff'] += 1
            check((row['inputs'][task]['ticket_role'] != role) == (cond == 'wrong_ticket'), 'card fault')
            gt = 'q0' if role == 'service_record' else ('q3' if kind == 'directory' else 'q5')
            for arm, (stream, field) in ARMS.items():
                pred = row['predictions'][task][stream]
                output, issued = pred[field], pred['issued_ns']
                check(tick <= issued < sealed['frozen_ns'] and
                      issued < ledger['received_ns'] and output and set(output) <= set(ALL_PHASES) and
                      len(set(output)) == len(output), 'invalid prediction or issue after receiving final result')
                timely = issued < min(end, start + plan['technical_deadline_ms'] * 1000000)
                correct = output == [gt]
                records[arm].append((cond,kind,gt,correct,timely,len(output),gt in output,issued-start,issued-tick))
                timely_tasks[arm] += timely and correct
        for arm in ARMS:
            pair_outcomes[cond,arm] += timely_tasks[arm] == 2
    report = {}
    for arm, series in records.items():
        report[arm] = {
            'all':summarize(series),
            'by_phase':{p:summarize([r for r in series if r[2] == p]) for p in ('q0','q3','q5')},
            'by_condition':{c:{**summarize([r for r in series if r[0] == c]),
                               'both_tasks_correct_in_time':pair_outcomes[c,arm]} for c in plan['conditions']},
            'by_condition_and_phase':{c:{p:summarize([r for r in series if r[0] == c and r[2] == p])
                                     for p in ('q0','q3','q5')} for c in plan['conditions']},
        }
    n_pairs = 2 * plan['pairs_per_cell']
    expected_wrong = 2 * n_pairs
    primary = report['route_and_work']['by_condition']
    return {'predictions_sha256':sealed['predictions_sha256'], 'reference_sha256':file_digest(raw),
            'clock':sealed['clock'], 'pairs':len(rows), 'tasks':len(observations), 'peer_checks':dict(seen_endpoints),
            'deadline_ms':plan['technical_deadline_ms'], 'criteria':{
                'all_matching_pairs_timely':primary['matching_ticket']['both_tasks_correct_in_time'] == n_pairs,
                'all_wrong_ticket_pairs_timely':primary['wrong_ticket']['both_tasks_correct_in_time'] == n_pairs,
                'no_wrong_singleton_on_disturbed_routes':all(primary[c]['wrong_singleton'] == 0 for c in
                                                        ('late_route','foreign_operation','shared_endpoint')),
                'wrong_ticket_baseline_exposes_fault':
                    report['ticket_and_work']['by_condition']['wrong_ticket']['wrong_singleton'] == expected_wrong},
            'arms':report}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    print(json.dumps(examine(parser.parse_args().folder), indent=2, allow_nan=False))
