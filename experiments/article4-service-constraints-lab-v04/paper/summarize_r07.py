"""Prepare editorial tables from the completed, unchanged r07 independent audit.

No experiment or execution module is imported. Registered endpoint flags are
copied rather than redefined. A terminal branch remains unexecuted downstream
work, never zero observed evaluation outcomes.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUDIT = ROOT / 'r07' / 'analysis_final'
POLICIES = ('readmit', 'no_readmit', 'keep')
ACTIONS = ('a0', 'aE', 'aS')


def require(value, message):
    if not value:
        raise ValueError(message)


def main():
    sources = {}

    def read(name):
        raw = (AUDIT / name).read_bytes()
        sources[name] = hashlib.sha256(raw).hexdigest()
        return json.loads(raw)

    summary = read('summary.json')
    endpoint = read('version_readmission_outcomes.json')
    require(summary['audit_passed'] is True, 'Independent audit must pass')
    require(summary['assigned_lifecycle_fully_accounted'] is True, 'Lifecycle must be closed')
    require(summary['observed_windows'] + summary['unexecuted_conditional_windows'] == 255,
            'Assigned lifecycle denominator differs')
    require(endpoint == summary['version_readmission_outcomes'], 'Registered endpoint copies differ')
    rows_by_stage, reports, all_rows = {}, {}, []
    for key, counts in summary['stage_status'].items():
        if not counts['observed']:
            require(counts['status'] in {'not_started_due_to_terminal_calibration',
                                        'not_started_due_to_terminal_parent_calibration'},
                    'Unexecuted stage lacks a terminal reason: ' + key)
            continue
        report = read(key + '/summary.json')
        rows = read(key + '/episodes.json')
        require(report['audit_passed'] is True and len(rows) == counts['observed'] == counts['planned'],
                'Stage denominator or audit differs: ' + key)
        require(all(row['valid_data'] is True for row in rows), 'Invalid reconstructed row')
        require(report['overall']['windows'] == len(rows), 'Stage aggregate denominator differs')
        require(report['overall']['quality']['all_windows']['any'] == sum(r['quality_violation'] for r in rows),
                'Stage quality count differs')
        rows_by_stage[key], reports[key] = rows, report
        all_rows.extend(rows)
    require(len(all_rows) == summary['observed_windows'], 'Total measured denominator differs')
    evaluations = [r for key, rows in rows_by_stage.items() if key.endswith('/evaluation') for r in rows]
    require(summary['evaluation_measurements_only']['windows'] == len(evaluations),
            'Evaluation denominator differs')
    for policy in POLICIES:
        observed = [r for r in evaluations if r['policy'] == policy]
        aggregate = summary['evaluation_by_policy'][policy]
        require(aggregate['windows'] == len(observed), 'Policy denominator differs')
        require(aggregate['actions'] == {a: sum(r['action'] == a for r in observed) for a in ACTIONS},
                'Policy actions differ')
        require(aggregate['historical_revocations'] == sum(r['mask_revoked'] for r in observed),
                'Policy revocation count differs')

    versions = {}
    for cycle in (1, 2):
        prefix = f'cycle{cycle:02d}/'
        cal, qual, evaluation = [reports.get(prefix + stage) for stage in ('calibration', 'qualification', 'evaluation')]
        entry = {'lifecycle': summary['cycle_states'][str(cycle)],
                 'forecast_from_complete_new_calibration': cal.get('prospective_forecasts_from_raw') if cal else None,
                 'qualification': qual.get('qualification_recomputed') if qual else None,
                 'evaluation_observed': evaluation is not None}
        if evaluation:
            admitted = read(prefix + 'admission/summary.json')
            entry.update(initial_masks_by_history=evaluation['initial_masks_by_history'],
                         final_masks_by_history=evaluation['final_historical_masks'],
                         evaluation_by_policy=evaluation['by_policy'],
                         evaluation_by_mode_policy=evaluation['by_mode_policy'],
                         admission_sha256=admitted['admission_sha256'],
                         admission_created_utc=admitted['admission']['created_utc'],
                         parent=admitted['admission']['parent'],
                         own_version_transitions=admitted['admission']['histories'])
        versions[str(cycle)] = entry

    def compact_row(r):
        keys = ('id', 'cycle', 'history_key', 'trajectory_step', 'policy', 'family', 'mode',
                'action', 'reason', 'spent_errors', 'total_errors', 'X', 'forecast', 'limits',
                'quality_violation', 'forecast_exceedance', 'context_match', 'V_before', 'V_after',
                'mask_revoked', 'mask_update_reason', 'selected_model_coverage', 'disturbance',
                'old_cap_mask', 'old_cap_shadow_choice', 'old_cap_same_input_action_effect')
        return {key: r.get(key) for key in keys}

    effects = [r for r in evaluations if r.get('old_cap_same_input_action_effect')]
    output = {
        'purpose': 'Editorial presentation of the registered independent r07 audit; no new measurements or endpoint rules',
        'registered_source_commit': summary['source_commit'],
        'observed_windows': summary['observed_windows'],
        'unexecuted_conditional_windows': summary['unexecuted_conditional_windows'],
        'stage_status': summary['stage_status'],
        'registered_primary_outcomes': endpoint,
        'overall_actual_measurements': summary['overall_actual_measurements'],
        'calibration_measurements_only': summary['calibration_measurements_only'],
        'qualification_measurements_only': summary['qualification_measurements_only'],
        'evaluation_measurements_only': summary['evaluation_measurements_only'],
        'evaluation_by_policy': summary['evaluation_by_policy'],
        'versions': versions,
        'all_stage_prefix_error_distribution': dict(sorted(Counter(r['spent_errors'] for r in all_rows).items())),
        'evaluation_prefix_error_distribution': dict(sorted(Counter(r['spent_errors'] for r in evaluations).items())),
        'all_stage_quality_violation_records': [compact_row(r) for r in all_rows if r['quality_violation']],
        'evaluation_forecast_exceedance_records': [compact_row(r) for r in evaluations if r['forecast_exceedance']],
        'evaluation_revocation_records': [compact_row(r) for r in evaluations if r['mask_revoked']],
        'U2_same_input_old_cap_effect_records': [compact_row(r) for r in effects],
        'U2_same_input_old_cap_action_pairs': [{'factual': a, 'old_cap_calculated': b, 'count': count}
            for (a, b), count in sorted(Counter((r['action'], r['old_cap_shadow_action']) for r in effects).items())],
        'new_physical_windows': 0,
        'source_sha256': sources,
    }
    (AUDIT / 'paper_summary.json').write_text(json.dumps(output, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'observed': output['observed_windows'],
                      'unexecuted_conditional': output['unexecuted_conditional_windows'],
                      'strict_primary_positive_histories': endpoint['strict_primary_positive_histories'],
                      'evaluation_windows': len(evaluations), 'old_cap_effects': len(effects),
                      'source_files': len(sources)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
