"""Replay the frozen phase relation on the November H1/H2 native-source grids."""
import argparse
from collections import Counter
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import sys

from workflow_phase_review.relation import PHASES, UNKNOWN, interpret
from workflow_queue_admission_fit.model import Session
from workflow_queue_admission_fit.stream import HERE as MODEL, load_model

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
SOURCE = LAB/'deployment/eve-ng-operator/validation/H1-H2-native-two-second-source-observability-20261108.json'
REG = LAB/'workflow_phase_benign_control/registration.json'
OUT = HERE/'result.json'
sys.path.insert(0, str(LAB/'deployment/corporate-cohort-v4'))
from phase_entry_normalization_v4 import POLICY_ID, project_normalized_tick


def check(condition, message):
    if not condition:
        raise ValueError(message)


def pinned(path, digest):
    raw = path.read_bytes()
    check(sha256(raw).hexdigest() == digest, 'input digest differs')
    return json.loads(raw)


def key(identity, clock):
    epoch = identity['session_source_epoch']
    return (epoch['asset_id'], epoch['boot_id'], epoch['producer_id'], identity['server_session_id'],
            identity['target_scope_id'], clock)


def truth_key(entity):
    return tuple(entity[k] for k in ('source_asset', 'source_boot_id', 'source_producer_id',
                                      'actual_server_session_id', 'target_scope', 'reference_clock_id'))


def native_inventory(projection):
    """Audit the positively identified producer and semantics of every projected admission."""
    meta = projection['projected_record']
    check(meta['private_oracle_loaded'] is False and meta['live_decision_latency_measured'] is False,
          'different source provenance or timing')
    effects = {x['source_window_id']: x for x in projection['source_effect_support']}
    operations = Counter()
    lineages = 0
    windows = set()
    event_ids = set()
    for window in projection['original_windows']:
        k = key(window, window['reference_clock_id']), window['scheduled_decision_epoch']
        check(k not in windows, 'duplicate historical observation')
        windows.add(k)
        effect = effects.pop(window['window_id'])
        check(effect['GT_or_private_role_used'] is False and effect['benign_or_malicious_intent_proved'] is False
              and effect['physical_agent_attribution'] == 'unresolved'
              and window['whole_behavior_coverage'] == 'unobserved'
              and window['admission_mode'] == 'offline_replay', 'review operational meaning of new source')
        for field in ('activity','context_updates'):
            for item in window[field]:
                event = item['admission']
                check(event['event_id'] not in event_ids, 'expected unique admissions on these grids')
                event_ids.add(event['event_id'])
                check(event['kind'] == 'native_delegated_positive_proof_complete_event_v3a'
                      and event['origin_attribution']['physical_client_agent_proved'] is False,
                      'unreviewed event family')
                payload = event['payload']
                if field == 'activity':
                    check(event['record_type'] == 'activity' and payload['context_only'] is False,
                          'unreviewed activity type')
                    operation = payload['native_fact']['operation']
                    check(operation in ('collection_action','discovery_action','execution_context',
                                        'remote_authentication','remote_connection','remote_session_open','session_open'),
                          'unreviewed native operation')
                    operations[operation] += 1
                else:
                    check(event['record_type'] == 'lineage_update' and payload['context_only'] is True
                          and payload['native_fact'] is None, 'unreviewed context source')
                    lineages += 1
    check(not effects, 'effect roster differs')
    return windows, dict(sorted(operations.items())), lineages


def replay_case(index, files, grid):
    recipe, projection, annotation = (pinned(path, index[pin]) for path, pin in zip(files, (
        'recipe_sha256_raw','genuine_projection_sha256_raw','independent_phase_annotation_sha256_raw'), strict=True))
    check(annotation['policy_id'] == POLICY_ID, 'review changed reference semantics')
    windows, operations, lineages = native_inventory(projection)
    clock = recipe['run']['reference_clock_id']
    opportunities = {(truth_key(x['entity']), x['tick']): x for x in grid['all_opportunities']}
    check(len(opportunities) == len(grid['all_opportunities']), 'duplicate opportunities')
    groups = {truth_key(g['entity']): g for g in annotation['entities']}
    times = [s['emitted_at_epoch'] for s in recipe['schedule'] if s['kind'] == 'tick']
    check(len(set(times)) == len(times) == recipe['tick_count'] == index['registered_original_ticks']
          and all(b-a == 2 for a,b in zip(times,times[1:])), 'different original schedule')
    counts, known = Counter(), Counter()
    frozen = load_model(MODEL)
    for roster in recipe['roster']:
        identity = roster['identity']
        eid = key(identity,clock)
        binding = (identity['public_entity_id'], eid[3], '/'.join(eid[:3]), eid[4], clock)
        no_queue = Session(eid[3], binding[2], frozen)
        for t in times:
            tick = int(Decimal(str(t)) * 1_000_000_000)
            # Only the native service feed was acquired. No queue census is fabricated.
            point = no_queue.decide(tick)['point']
            report = interpret(binding, tick, point, {'A':UNKNOWN,'B':UNKNOWN}, witnesses=())
            check(report['phases'] == list(PHASES) and report['reason'] == 'no_exclusive_task_context',
                  'frozen fallback changed')
            counts['scheduled'] += 1
            counts['all_six'] += 1
            present = (eid,t) in windows
            windows.discard((eid,t))
            counts['with_native_observation'] += int(present)
            # The separately reviewed cumulative phase is accessed only after the output.
            reference = opportunities.pop((eid,t))
            phase = 'unknown'
            if eid in groups and roster['observation_start_epoch'] <= t < roster['observation_end_epoch']:
                phase = project_normalized_tick(groups[eid], decision_bracket=[t,t])['state']
            check(reference['genuine_nonempty_observation'] == present
                  and reference['reviewed_phase'] == phase, 'separate historic reconstruction differs')
            if phase != 'unknown':
                known[phase] += 1
                counts['observation_and_known_attained_phase'] += int(present)
    check(not opportunities and not windows, 'private grids differ')
    return {'event_operation_counts': operations,'lineage_updates': lineages,'ticks': dict(counts),
            'attained_phase_ticks': dict(sorted(known.items())),'known_current_task_incident_phase_ticks': 0}


def verify_public(result, index):
    for row in index['rows']:
        case = result['cases']['H'+str(row['case'])]
        counts = row['per_state_original_tick_counts']
        check(case['attained_phase_ticks'] == {q:x['known_scheduled_entity_ticks'] for q,x in counts.items()}
              and case['ticks']['scheduled'] == row['all_original_entity_tick_opportunities']
              and case['ticks']['observation_and_known_attained_phase'] == sum(x['nonempty_observations'] for x in counts.values())
              and case['ticks']['all_six'] == case['ticks']['scheduled']
              and case['known_current_task_incident_phase_ticks'] == 0, 'public counts differ')
    # These four schema controls contain no acquired measurements.
    for a in (0,1):
        for b in (0,1):
            output = interpret(('control','sid','epoch','scope','clock'),1,{'A':a,'B':b},
                               {'A':UNKNOWN,'B':UNKNOWN}, ())
            check(output['phases'] == list(PHASES) and output['reason'] == 'no_exclusive_task_context',
                  'frozen missing-input control differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--grid', type=Path)
    parser.add_argument('--case', nargs=3, action='append', type=Path, metavar=('RECIPE','PROJECTION','ANNOTATION'))
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    pins = json.loads(REG.read_bytes())['files']
    for filename in ('workflow_phase_review/relation.py','workflow_queue_admission_fit/model.py'):
        check(sha256((LAB/filename).read_bytes()).hexdigest() == pins[filename], 'published rule or model code differs')
    index = json.loads(SOURCE.read_bytes())
    if args.grid or args.case or args.save:
        check(args.grid and args.case and len(args.case)==len(index['rows']), 'supply all pinned source files')
        grid = pinned(args.grid, index['complete_original_tick_analysis_sha256_raw'])
        result = {'schema': 'Lab02.H-native-phase-feasibility/1', 'phase_target': 'historical attained entity phase',
                  'phase_accuracy_for_current_task': None, 'queue_contribution_on_incidents': None,
                  'online_phase_latency': None, 'cases':{}}
        for row, inputs, grid_case in zip(index['rows'],args.case,grid['rows'], strict=True):
            check(row['case'] == grid_case['case'], 'case order differs')
            result['cases'][f"H{row['case']}"] = replay_case(row, inputs, grid_case)
        verify_public(result,index)
        if args.save:
            with OUT.open('x',encoding='utf-8',newline='\n') as out:
                json.dump(result,out,sort_keys=True,indent=2,allow_nan=False)
                out.write('\n')
        check(result == json.loads(OUT.read_bytes()),'private replay differs from aggregate')
        print('Reproduced pinned private H1/H2 grids, projections and historical annotations.')
    else:
        verify_public(json.loads(OUT.read_bytes()),index)
        print('Verified public denominators and missing-input controls. Private archives were not replayed.')


if __name__ == '__main__':
    main()
