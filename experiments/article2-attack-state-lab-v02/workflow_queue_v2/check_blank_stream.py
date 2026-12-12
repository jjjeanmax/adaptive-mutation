"""Counterfactual total telemetry loss on the already sealed W-Q2 TEST archive."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from workflow_queue_v1.dataset import digest, partition, read
from .runtime import CODES, require
from .stream import MODEL_SHA, POLICY_SHA, Service, VERSION


HERE = Path(__file__).resolve().parent
RESULT_SHA = 'e7c35f07ca433d6ccbdd5d0f010e4654da6816c1875b5f51cc68d4a5bbfd8cf9'
REG_SHA = '0904fabd7cc5d50e6536863438d9f5dfb2bfbfc27161a78b6cdc29086279a393'
PRED_SHA = 'c2101bd7dfec8be9434af62a9badea3a4b2be103693198c55ac1a53b37497666'
STREAM_SHA = 'b677723e9a07a4334d5f8399fc56742dbf43f3a3f6f78d8873c2c21e2d58d87b'


def diagnose(capture, model, policy):
    root = Path(capture)
    require(digest(HERE/'stream.py') == STREAM_SHA, 'unexpected stream implementation')
    result = read(root/'wq2-test-results.json', RESULT_SHA)
    reg = read(root/'registration.json', REG_SHA)
    forecast = read(root/'wq2-test-predictions.json', PRED_SHA)
    require(result['run_id'] == reg['run_id'] == forecast['run_id'] and
            result['registration_sha256'] == forecast['registration_sha256'] == REG_SHA and
            result['predictions_sha256'] == PRED_SHA and
            result['model_sha256'] == forecast['model_sha256'] == MODEL_SHA and
            result['policy_sha256'] == forecast['policy_sha256'] == POLICY_SHA,
            'archive does not match prospectively sealed model and policy')
    # This reconstructs independent caller-based labels and validates durable
    # entry/return receipts, manifests, source schedules and session identities.
    # No readings reconstructed there are passed to the streaming estimator.
    rows, _, truth_sha, _ = partition(root, 'TEST', True)
    require(truth_sha == result['labeled_dataset_sha256'], 'reference data differ from sealed TEST')
    labels = {r['tick_id']:r['Y'] for r in rows}
    require(len(rows) == len(labels) == result['registered_ticks'] and
            labels.keys() == forecast['predictions'].keys(), 'reference and forecast grids differ')
    service = Service(model, policy)
    train = {c:service.model['train_prevalence'][c] for c in CODES}
    threshold = service.policy['thresholds']
    expected = {c:int(train[c] >= threshold[c]) for c in CODES}
    observed = {c:Counter() for c in CODES}
    filled = set()
    session_count = 0

    def tally(row):
        key = row['tick_id']
        require(key in labels and key not in filled, 'unexpected or repeated original tick')
        require(row['decision_basis'] == 'train_prevalence' and row['reason'] == 'no_received_sample'
                and row['age_ns'] is None and row['consumer_arrival_ns'] is None
                and row['history_peak'] is None and row['assumed_prevalence'] == train,
                'empty session unexpectedly has evidence')
        for c in CODES:
            answer = row['point'][c]
            require(type(answer) is int and answer == expected[c]
                    and row['measured_probability'][c] is None, 'invalid fallback output')
            actual = labels[key][c]
            observed[c][(actual, answer)] += 1
        filled.add(key)

    groups = [g for g in reg['groups'] if g['split'] == 'TEST']
    for group in groups:
        i = group['group']
        name = f'g{i:03d}'
        source = read(root/name/'source.json', forecast['source_sha256_by_group'][name])
        registered = {s['sid']:s['tick_offsets_ns'] for s in group['sessions']}
        source_by_sid = {s['sid']:s for s in source['sessions']}
        require(source_by_sid.keys() == registered.keys(), 'source roster mismatch')
        for sid, offsets in registered.items():
            obs = source_by_sid[sid]
            origin = obs['origin_ns']
            ticks = [origin + off for off in offsets]
            require(ticks == obs['ticks'], 'source enrollment grid mismatch')
            binding = (reg['run_id'], i, sid, reg['boot'], reg['clock'], obs['pid'], obs['pid_start'], origin)
            session = service.enroll(binding)
            # Deliberately omit receive(). The production method issues the whole
            # elapsed grid at once in logical time, including the final tick.
            service.close(session, ticks[-1], tally)
            session_count += 1
    require(filled == labels.keys() and session_count == result['sessions']
            and len(groups) == result['groups'], 'incomplete blank-stream assessment')
    counts = {}
    for c, matrix in observed.items():
        truth0 = matrix[(0, 0)] + matrix[(0, 1)]
        truth1 = matrix[(1, 0)] + matrix[(1, 1)]
        unknown = matrix[(None, 0)] + matrix[(None, 1)]
        real = result['methods']['W-Q2'][c]['ticks']
        require((truth0, truth1, unknown) == (real['TN']+real['FP'], real['FN']+real['TP'],
                real['truth_unknown_answer_0']+real['truth_unknown_answer_1']),
                'independently reconstructed denominators differ')
        support = service.model['support'][c]['TRAIN']
        n = support['positive_ticks'] + support['negative_ticks']
        require(train[c] == support['positive_ticks']/n, 'training reference inconsistency')
        counts[c] = {
            'TRAIN_positive_ticks':support['positive_ticks'], 'TRAIN_known_eligible_ticks':n,
            'TRAIN_prevalence':train[c], 'threshold':threshold[c], 'point_on_empty_input':expected[c],
            'known_test_ticks':truth0+truth1, 'positive_test_ticks':truth1,
            'missed_positive_test_ticks':matrix[(1, 0)], 'negative_test_ticks':truth0,
            'false_positive_test_ticks':matrix[(0, 1)], 'unknown_test_ticks':unknown,
            'recall_on_known_active':matrix[(1,1)]/truth1,
            'answers_0':sum(matrix[(v,0)] for v in (0,1,None)),
            'answers_1':sum(matrix[(v,1)] for v in (0,1,None))}
    return {'kind':'post_hoc_counterfactual_total_source_loss','profile':VERSION,
            'scope':'Known operational A/B activity on the previously enrolled instrumented service TEST. '
                    'Software evaluation with no receipts. This is not a measured physical outage or attack attribution.',
            'checker_sha256':digest(Path(__file__)), 'stream_sha256':STREAM_SHA,
            'registration_sha256':REG_SHA,'original_results_sha256':RESULT_SHA,
            'original_predictions_sha256':PRED_SHA,'labeled_TEST_dataset_sha256':truth_sha,
            'model_sha256':MODEL_SHA,'policy_sha256':POLICY_SHA,'groups':len(groups),'sessions':session_count,
            'registered_ticks':len(filled),'binary_outputs_checked':len(filled)*len(CODES),
            'source_receipts_submitted':0,'measured_probabilities_present':0,
            'per_code':counts}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture',type=Path)
    parser.add_argument('--model',type=Path,default=HERE/'measured/wq2-model.json')
    parser.add_argument('--policy',type=Path,default=HERE/'measured/wq2-policy.json')
    parser.add_argument('--output',type=Path,help='write new JSON exclusively; default is stdout')
    args = parser.parse_args()
    record = diagnose(args.capture, args.model, args.policy)
    raw = (json.dumps(record,ensure_ascii=True,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    if args.output is None:
        sys.stdout.buffer.write(raw)
    else:
        with args.output.open('xb') as f:
            f.write(raw)
