"""Held-out, inference-only counterfactual checks of source-context dependence.

The original reference labels are retained. These interventions are stress tests,
not new capture evidence and not inputs to fitting or threshold selection.
"""
import argparse
import copy
import json
from pathlib import Path
import numpy as np
from evaluator_runtime import evaluate_windows, load_bundle
from r07_train import read_jsonl
from r07_models import evaluate_decisions, detection_delay


CONTEXTS = {
    'missing_context': {},
    'unknown_external': {'principal_type': 'unknown'},
    'allowlist_only': {'allowlisted': True},
    'trusted_identity_without_ticket': {
        'allowlisted': True, 'corporate_vpn': True, 'identity_verified': True,
        'managed_device': True, 'principal_type': 'employee'},
    'trusted_approved_in_scope': {
        'allowlisted': True, 'corporate_vpn': True, 'identity_verified': True,
        'managed_device': True, 'approved_ticket_active': True,
        'scope_match': True, 'window_valid': True, 'principal_type': 'tester'},
}


def intervention(records, context):
    result = copy.deepcopy(records)
    for record in result:
        for event in record['events']:
            event['source_context'] = copy.deepcopy(context)
            event.pop('source_context_present', None)
    return result


def evaluate_variant(records, bundle):
    observations = [{'family_id': r['family_id'], 'window_index': r['window_index'],
                     'events': r['events']} for r in records]
    outputs = evaluate_windows(observations, bundle)['results']
    references = {(r['family_id'], r['window_index']): r for r in records}
    aligned = [(references[(x['family_id'], x['window_index'])], {}) for x in outputs]
    probabilities = np.asarray([[x['state_distribution'][f'q{k}'] for k in range(6)] for x in outputs])
    threshold = float(bundle['attack_thresholds']['P3'])
    metrics = evaluate_decisions(aligned, probabilities, threshold, outputs)
    metrics['detection_delay'] = detection_delay(aligned, probabilities, threshold, outputs)
    metrics['per_scenario'] = {}
    for scenario in sorted({r['scenario'] for r, _ in aligned}):
        indices = [i for i, (r, _) in enumerate(aligned) if r['scenario'] == scenario]
        metrics['per_scenario'][scenario] = evaluate_decisions(
            [aligned[i] for i in indices], probabilities[indices], threshold,
            [outputs[i] for i in indices])
    return metrics


def run(dataset, evaluation, output):
    evaluation = Path(evaluation)
    manifest = json.loads((evaluation / 'manifest.json').read_text(encoding='utf-8'))
    families = set(manifest['split_family_ids']['test'])
    records = [r for r in read_jsonl(dataset) if r['family_id'] in families]
    if not records:
        raise ValueError('no held-out test records')
    bundle = load_bundle(evaluation / 'models.joblib')
    variants = {'observed_context': evaluate_variant(copy.deepcopy(records), bundle)}
    for name, context in CONTEXTS.items():
        variants[name] = evaluate_variant(intervention(records, context), bundle)
    report = {
        'data_kind': 'synthetic_held_out_context_interventions',
        'protocol': 'same frozen models and thresholds, same held-out telemetry and reference labels',
        'test_families': len(families), 'test_windows': len(records),
        'training_or_calibration_performed': False,
        'limitations': [
            'Counterfactual metadata replacement is a robustness diagnostic, not independent real-world evidence.',
            'trusted_approved_in_scope retains malicious reference labels to model compromised authorized identities.',
            'Telemetry-identical authorized tests and malicious activity cannot be distinguished from these observations alone.',
            'Benign reference labels stay fixed even when ticket metadata is removed; this represents lost or unavailable enrichment.'],
        'variants': variants,
    }
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--dataset', required=True)
    parser.add_argument('--evaluation', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    report = run(args.dataset, args.evaluation, args.output)
    print(json.dumps({name: {'coverage': value['coverage'], 'binary': value['binary']}
                      for name, value in report['variants'].items()}, indent=2))
