"""Paired, receiver-timed phase endpoint on a sealed roster and independent labels."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path

from .evaluate import (PHASES, TASK_PROFILE, anchored, binding, load_archive, names, natural, parse,
                       pinned, pred_index, ratio, require, roster_index, truth_index)
from .task_changes import ChangeSummary, Episode, continuous_labels
from .task_receiver import decision_digest
from .task_replay import distinct_sources


ARMS = ('context', 'combined')
PHASE_FIELD = {'context': 'context_only_phases', 'combined': 'phases'}


def policy_settings(policy, roster, *, task_bound=False):
    profile = 'Lab02-phase-delivery-policy/2' if task_bound else 'Lab02-phase-delivery-policy/1'
    require(policy.get('profile') == profile, 'invalid delivery policy')
    require(natural(policy.get('deadline_ns')) and policy['deadline_ns'] > 0, 'positive deadline required')
    budget = policy.get('max_exclusion_risk')
    require(isinstance(budget, list) and len(budget) == 2 and all(natural(x) for x in budget)
            and 0 <= budget[0] <= budget[1] and budget[1] > 0, 'expected a risk fraction')
    require(policy.get('layout') in ('paired_envelope', 'separate'), 'invalid receiver layout')
    require(isinstance(policy.get('receiver_source_id'), str)
            and policy['receiver_source_id'].strip(), 'receiver source required')
    groups = {}
    for row in policy['groups']:
        key, name = binding(row, task_bound=task_bound), row['group_id']
        require(key not in groups and isinstance(name, str) and name.strip(), 'invalid group assignment')
        groups[key] = name
    require(groups.keys() == roster.keys(), 'registered groups must cover the entire roster')
    return groups


def arm_times(row, layout):
    separate = row.get('branch_issued_ns')
    if separate is None:
        # The existing row is the combined decision. A separate context arm needs its own stamp.
        return {'context': row['issued_ns'] if layout == 'paired_envelope' else None, 'combined': row['issued_ns']}
    require(layout == 'separate' and isinstance(separate, dict) and set(separate) == set(ARMS),
            'unexpected per-arm issue metadata')
    require(all(t is None or natural(t) and t >= row['tick_ns'] for t in separate.values()),
            'invalid per-arm issue times')
    require(separate['combined'] == row['issued_ns'], 'combined issue differs from the original row')
    return separate


def receiver_index(document, policy, rows, truth, timing_mode, *, task_bound=False, strict_stream=False):
    deliveries = {}
    previous = {}
    if strict_stream:
        require(task_bound and policy['layout'] == 'paired_envelope', 'expected a paired task stream')
        require(distinct_sources((*truth['online_source_ids'], policy['receiver_source_id'])),
                'overlapping task source or receiver aliases')
    if document is None:
        return deliveries
    require(timing_mode == 'live', 'retrospective outputs cannot acquire a live receipt')
    profile = 'Lab02-phase-receiver/2' if task_bound else 'Lab02-phase-receiver/1'
    require(document.get('profile') == profile
            and document.get('source_id') == policy['receiver_source_id'], 'unregistered receiver source')
    sources = set(truth['online_source_ids'])
    sources.update(r['source_id'] for r in truth['evidence'].values())
    require(document['source_id'] not in sources, 'receiver source also supplied prediction inputs or phase labels')
    for receipt in document['receipts']:
        key, tick, arrival = binding(receipt, task_bound=task_bound), receipt['tick_ns'], receipt['received_ns']
        require(natural(tick) and natural(arrival) and arrival >= tick and (key, tick) in rows,
                'receipt missing a matching decision or impossible time')
        require(receipt.get('receiver_clock_domain') == key[4], 'different receiver clock')
        expected = set(ARMS) if policy['layout'] == 'paired_envelope' else None
        payload = receipt['observed_phase_sets']
        require(isinstance(payload, dict) and
                (set(payload) == expected if expected is not None
                 else len(payload) == 1 and set(payload) <= set(ARMS)), 'wrong receipt envelope')
        row = rows[key, tick]
        if strict_stream:
            require('decision_sha256' in receipt, 'missing decision digest')
            require(key not in previous or (tick > previous[key][0] and arrival >= previous[key][1]),
                    'invalid task receiver chronology')
            previous[key] = tick, arrival
        if 'decision_sha256' in receipt:
            require(receipt['decision_sha256'] == decision_digest(row), 'receipt decision digest differs')
        issued = arm_times(row, policy['layout'])
        for arm, observed in payload.items():
            require(observed == row[PHASE_FIELD[arm]], 'received phases differ from saved prediction')
            require(issued[arm] is None or arrival >= issued[arm], 'receipt predates issue')
            require((key, tick, arm) not in deliveries, 'duplicate receipt')
            deliveries[key, tick, arm] = arrival
    return deliveries


def tick_outcome(row, arm, issued, arrival, phase, limit, end):
    # -1 is unknown, 0 a measured or logically certain failure, 1 a confirmed success.
    if row is None:
        return -1
    if row[PHASE_FIELD[arm]] != [phase]:
        return 0
    # A singleton in the context branch is identical in the combined branch.
    # Old descriptive archives without an evidence deadline keep their original metric.
    if 'valid_until_ns' in row:
        expiry = row['valid_until_ns']
        require(natural(expiry) and expiry > row['tick_ns'], 'invalid singleton lifetime')
        end = min(end, expiry)
    if issued is not None and (issued > limit or issued >= end):
        return 0
    if arrival is None:
        return -1
    return int(arrival <= limit and arrival < end)


def accumulate(c, row, phase, outcomes, arrivals, shared, current=None):
    c['known'] += 1
    c['missing_prediction'] += row is None
    for arm in ARMS:
        c[arm, 'receipt'] += arrivals[arm] is not None
        c[arm, 'excluded'] += row is not None and phase not in row[PHASE_FIELD[arm]]
        c[arm, 'singleton_correct'] += row is not None and row[PHASE_FIELD[arm]] == [phase]
        c[arm, 'size_sum'] += len(row[PHASE_FIELD[arm]]) if row is not None else 0
        c[arm, 'timely'] += outcomes[arm] == 1
        c[arm, 'unresolved'] += outcomes[arm] < 0
        if current is not None:
            c[arm, 'current'] += current[arm] == 1
            c[arm, 'current_unknown'] += current[arm] < 0
    # Identical recorded answers in a shared envelope succeed or fail together,
    # even when the receipt is missing. A missing prediction provides no such tie.
    joint = shared and row is not None and row['phases'] == row['context_only_phases']
    _accumulate_pair(c, 'timely', outcomes, joint)
    if current is not None:
        _accumulate_pair(c, 'current', current, joint)


def _accumulate_pair(c, endpoint, outcomes, joint):
    plain, combined = (outcomes[arm] for arm in ARMS)
    if min(plain, combined) >= 0:
        pair = {(0,0):'neither',(0,1):'combined_only',(1,0):'context_only',(1,1):'both'}[plain, combined]
    else:
        pair = 'unresolved'
    c[endpoint, 'pair', pair] += 1
    if not joint:
        c[endpoint, 'delta_lo'] += max(combined, 0) - (plain if plain >= 0 else 1)
        c[endpoint, 'delta_hi'] += (combined if combined >= 0 else 1) - max(plain, 0)


def summarize(c, budget, *, strict_stream=False):
    n = c['known']
    result = {'known_phase_ticks': n, 'unknown_phase_ticks': c['unknown'], 'missing_predictions_known': c['missing_prediction']}
    for arm in ARMS:
        good, excluded = c[arm,'timely'], c[arm,'excluded']
        good_max = good + c[arm,'unresolved']
        excluded_max = excluded + c['missing_prediction']
        empirical = 'unresolved'
        if n and excluded*budget[1] > n*budget[0]:
            empirical = 'exceeds'
        elif n and excluded_max*budget[1] <= n*budget[0]:
            empirical = 'within'
        result[arm] = {
            'receipts_known': c[arm,'receipt'], 'correct_singletons_ignoring_delivery': c[arm,'singleton_correct'],
            'mean_set_size_recorded': ratio(c[arm,'size_sum'], n - c['missing_prediction']),
            'timely_correct_count_bounds': [good,good_max],
            'timely_correct_fraction_bounds': [ratio(good,n), ratio(good_max,n)],
            'timely_correct_fraction': ratio(good,n) if good == good_max else None,
            'truth_exclusion_count_bounds': [excluded,excluded_max],
            'truth_exclusion_fraction_bounds': [ratio(excluded,n),ratio(excluded_max,n)],
            'empirical_exclusion_budget': empirical}
        if strict_stream:
            lo = c[arm, 'current']
            hi = lo + c[arm, 'current_unknown']
            result[arm].update(current_correct_count_bounds=[lo, hi],
                               current_correct_fraction_bounds=[ratio(lo, n), ratio(hi, n)])
    # Preserve the historical unprefixed difference for the service deadline.
    names = ('both','combined_only','context_only','neither','unresolved')
    result['timely_pairs'] = {name:c['timely','pair',name] for name in names}
    result['combined_minus_context_fraction_bounds'] = [ratio(c['timely',k],n) for k in ('delta_lo','delta_hi')]
    if strict_stream:
        result['current_pairs'] = {name:c['current','pair',name] for name in names}
        bounds = [c['current',k] for k in ('delta_lo','delta_hi')]
        result['current_combined_minus_context_count_bounds'] = bounds
        result['current_combined_minus_context_fraction_bounds'] = [ratio(v,n) for v in bounds]
    return result


def measure(roster, records, truth, policy, receiver=None, timing_mode='live', *, task_bound=False,
            strict_stream=False, operations=None):
    require(timing_mode in ('live', 'retrospective'), 'invalid timing mode')
    enrollment = roster_index(roster, task_bound=task_bound)
    groups = policy_settings(policy, enrollment, task_bound=task_bound)
    _, online_refs = pred_index(records, enrollment, timing_mode, task_bound=task_bound)
    labels = truth_index(truth, enrollment, online_refs, task_bound=task_bound)
    rows = {}
    for row in records:
        plain = row['context_only_phases']
        require(names(plain) and set(plain) <= set(PHASES) and set(row['phases']) <= set(plain),
                'invalid pair of phase sets')
        arm_times(row, policy['layout'])
        rows[binding(row, task_bound=task_bound),row['tick_ns']] = row
    receipts = receiver_index(receiver, policy, rows, truth, timing_mode, task_bound=task_bound,
                              strict_stream=strict_stream)
    total, by_phase, by_group = Counter(), defaultdict(Counter), defaultdict(Counter)
    changes = ChangeSummary(ARMS)
    for key, (origin, period, count, _) in enrollment.items():
        group = by_group[groups[key]]
        intervals = continuous_labels(labels[key]) if task_bound else labels[key]
        if task_bound:
            episodes = {i: Episode(*item[:4]) for i, item in enumerate(intervals) if item[3] is not None}
        starts = [item[0] for item in intervals]
        for index in range(1, count+1):
            tick = origin + index*period
            j = bisect_right(starts, tick)-1
            if j < 0 or tick >= intervals[j][1] or intervals[j][3] is None:
                total['unknown'] += 1
                group['unknown'] += 1
                continue
            _, end, _, phase, _ = intervals[j]
            row = rows.get((key,tick))
            # A replay can record its own issue clock, which does not bound historical delivery.
            times = arm_times(row, policy['layout']) if row is not None and timing_mode == 'live' else dict.fromkeys(ARMS)
            arrivals = {arm:receipts.get((key,tick,arm)) for arm in ARMS}
            outcomes = {arm:tick_outcome(row,arm,times[arm],arrivals[arm],phase,
                                         tick+policy['deadline_ns'],end) for arm in ARMS}
            current = None
            if task_bound:
                current = episodes[j].observe(row, tick, period, outcomes, arrivals, PHASE_FIELD, times,
                                              operations=operations, key=key)
            for counter in (total,by_phase[phase],group):
                accumulate(counter,row,phase,outcomes,arrivals,policy['layout']=='paired_envelope',
                           current if strict_stream else None)
        if task_bound:
            changes.add_task(groups[key], episodes.values())
    budget = policy['max_exclusion_risk']
    return {'timing_mode':timing_mode, 'deadline_ns':policy['deadline_ns'], 'max_exclusion_risk':budget,
            **({'task_changes': changes.report()} if task_bound else {}),
            'all':summarize(total,budget,strict_stream=strict_stream),
            'per_phase':{p:summarize(by_phase[p],budget,strict_stream=strict_stream) for p in PHASES},
            'per_group':{g:summarize(c,budget,strict_stream=strict_stream) for g,c in sorted(by_group.items())}}


def score(folder, manifest_sha, policy_sha, receiver_sha=None, predictions_sha=None):
    folder = Path(folder).resolve(strict=True)
    return score_loaded(folder, manifest_sha, policy_sha, receiver_sha, predictions_sha,
                        load_archive(folder, manifest_sha))


def score_loaded(folder, manifest_sha, policy_sha, receiver_sha, predictions_sha, archive, *,
                 strict_stream=False, operations=None):
    manifest, roster, records, truth, timing = archive
    policy = parse(pinned(anchored(folder,'delivery_policy.json'),policy_sha))
    require(policy.get('roster_sha256') == manifest['files_sha256']['roster.json'],
            'delivery policy roster differs')
    if predictions_sha is not None:
        require(predictions_sha == manifest['files_sha256']['predictions.jsonl'],
                'predictions differ from independent pre-adjudication pin')
    primary = {r['sha256'] for r in [*truth.get('online_evidence',{}).values(), *truth['evidence'].values()]}
    if manifest['profile'] == TASK_PROFILE:
        primary.update(r['observation_sha256'] for r in truth.get('online_evidence',{}).values())
    primary.update(manifest['files_sha256'].values())
    require(policy_sha not in primary, 'policy overlaps decision input or labels')
    receiver = None
    if receiver_sha is not None:
        require(receiver_sha not in primary | {manifest_sha,policy_sha}, 'receiver journal overlaps another source')
        receiver = parse(pinned(anchored(folder,'receiver.json'),receiver_sha))
    return {'manifest_sha256':manifest_sha,'policy_sha256':policy_sha,'receiver_sha256':receiver_sha,
            'prediction_pin_supplied':predictions_sha is not None,
            'label_profile':manifest['profile'], **measure(roster,records,truth,policy,receiver,timing,
                                                         task_bound=manifest['profile']==TASK_PROFILE,
                                                         strict_stream=strict_stream,operations=operations)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive',type=Path)
    parser.add_argument('--manifest-sha256',required=True)
    parser.add_argument('--policy-sha256',required=True)
    parser.add_argument('--receiver-sha256')
    parser.add_argument('--predictions-sha256')
    args = parser.parse_args()
    print(json.dumps(score(args.archive,args.manifest_sha256,args.policy_sha256,args.receiver_sha256,args.predictions_sha256),
                     indent=2,allow_nan=False))
