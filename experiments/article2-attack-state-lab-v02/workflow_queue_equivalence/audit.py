"""Post hoc error floor from equal inputs on the sealed W-Q2 TEST. No fitting."""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import sys

from workflow_queue_v1.dataset import digest, partition, read
from workflow_queue_v2.check_blank_stream import PRED_SHA, REG_SHA, RESULT_SHA
from workflow_queue_v2.runtime import CODES, FIELDS, load_model, positive_probability, require
from workflow_queue_v2.stream import MODEL_SHA, POLICY_SHA
from workflow_queue_v2.study import vector, versioned_partition


def census(observations):
    """Reduce known labels only. No majority labels or cell keys leave this function."""
    cells = defaultdict(Counter)
    unknown = 0
    for features, truth in observations:
        if truth is None:
            unknown += 1
        else:
            require(type(truth) is int and truth in (0, 1), 'invalid caller reference')
            cells[features][truth] += 1
    mixed = [n for n in cells.values() if n[0] and n[1]]
    return {
        'negative_ticks': sum(n[0] for n in cells.values()),
        'positive_ticks': sum(n[1] for n in cells.values()),
        'unknown_ticks': unknown,
        'distinct_inputs_with_known_reference': len(cells),
        'inputs_with_both_labels': len(mixed),
        'known_ticks_in_mixed_groups': sum(n.total() for n in mixed),
        'minimum_known_errors': sum(min(n[0], n[1]) for n in mixed),
    }


def audit(root):
    sealed = read(root/'wq2-test-results.json', RESULT_SHA)
    fc = read(root/'wq2-test-predictions.json', PRED_SHA)
    reg = read(root/'registration.json', REG_SHA)
    model = load_model(root/'wq2-model.json', MODEL_SHA, root/'wq2-policy.json', POLICY_SHA)
    require(reg['run_id'] == fc['run_id'] == sealed['run_id']
            and REG_SHA == fc['registration_sha256'] == sealed['registration_sha256']
            and PRED_SHA == sealed['predictions_sha256']
            and MODEL_SHA == fc['model_sha256'] == sealed['model_sha256']
            and POLICY_SHA == fc['policy_sha256'] == sealed['policy_sha256'], 'wrong assessment binding')
    # Rebuild as-of features without reading ground truth and verify the source-only digest.
    inputs, _, source_sha, _ = versioned_partition(root, 'TEST', False)
    require(source_sha == fc['source_dataset_sha256'] == sealed['source_dataset_sha256'], 'different source')
    points = fc['predictions']
    raw_to_scaled = {}
    for row in inputs:
        answer = points[row['tick_id']]
        sample = row['sample']
        present = sample is not None
        require(present == (answer['decision_basis'] == 'fresh_queue'), 'observation availability mismatch')
        if present:
            raw = tuple(vector(sample))
            scaled = tuple((v-m)/s for v,m,s in zip(raw, model.model['mean'], model.model['scale'], strict=True))
            raw_to_scaled[raw] = scaled
        for code in CODES:
            probability = positive_probability(sample, model.model, code) if present else None
            recorded = answer['measured_probability'][code]
            require(recorded is None if probability is None else
                    recorded is not None and math.isclose(recorded, probability, abs_tol=1e-14, rel_tol=0),
                    'preprocessing or probability mismatch')
            score = model.model['train_prevalence'][code] if probability is None else probability
            require(int(score >= model.policy['thresholds'][code]) == answer['point'][code], 'prediction mismatch')
    # On this corpus, distinct input/mask vectors remain distinct after standardization.
    require(len(raw_to_scaled) == len(set(raw_to_scaled.values())), 'scaled vector collision')

    reference, _, truth_sha, _ = partition(root, 'TEST', True)
    labels = {row['tick_id']:row['Y'] for row in reference}
    require(len(reference) == len(labels) == len(inputs) and
            {row['tick_id'] for row in inputs} == points.keys() == labels.keys() and
            truth_sha == sealed['labeled_dataset_sha256'], 'different labeled TEST')
    counts = {}
    for code in CODES:
        projections = {'all_six': FIELDS, 'own_three': tuple(k for k in FIELDS if k.startswith(code.lower())),
                       'both_current_without_history': tuple(k for k in FIELDS if not k.endswith('_peak'))}
        summaries = {}
        for name, fields in projections.items():
            obs = ((None if row['sample'] is None else tuple(row['sample'][k] for k in fields),
                    labels[row['tick_id']][code]) for row in inputs)
            summaries[name] = census(obs)
        actual = Counter((labels[k][code], pred['point'][code]) for k,pred in points.items())
        matrix = dict(TN=actual[0,0], FP=actual[0,1], FN=actual[1,0], TP=actual[1,1])
        require(all(v == sealed['methods']['W-Q2'][code]['ticks'][k] for k,v in matrix.items()),
                'different measured confusion matrix')
        errors = matrix['FN'] + matrix['FP']
        floor = summaries['all_six']['minimum_known_errors']
        require(floor <= errors and all(floor <= s['minimum_known_errors'] for s in summaries.values()),
                'inconsistent error floor')
        counts[code] = {'frozen_confusion':matrix, 'frozen_errors':errors,
                        'errors_above_full_vector_floor':errors-floor, 'projections':summaries}
    return {
        'kind':'post_hoc_empirical_minimum_symmetric_binary_tick_errors',
        'scope':'Only the known labels on this fixed TEST and functions of the stated feature projection. '
                'No model, cell-wise rule or threshold was fitted or exported.',
        'model_input_fields':list(FIELDS),
        'mask_semantics':'Each fresh input expands to (value, 1) per field. A missing measurement uses one fallback class.',
        'registered_ticks':len(inputs), 'distinct_fresh_vectors':len(raw_to_scaled),
        'fallback_ticks':sum(row['sample'] is None for row in inputs),
        'registered_sessions':len({row['session'] for row in inputs}),
        'registered_groups':len({row['group'] for row in inputs}), 'per_code':counts,
        'checker_sha256':digest(Path(__file__)), 'registration_sha256':REG_SHA,
        'sealed_predictions_sha256':PRED_SHA, 'sealed_results_sha256':RESULT_SHA,
        'source_dataset_sha256':source_sha, 'labeled_dataset_sha256':truth_sha,
        'model_sha256':MODEL_SHA, 'policy_sha256':POLICY_SHA,
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--check', type=Path, help='require byte-identical archived JSON')
    args = parser.parse_args()
    data = (json.dumps(audit(args.capture), ensure_ascii=True, indent=2, sort_keys=True) + '\n').encode()
    if args.check is not None:
        require(args.check.read_bytes() == data, 'published report differs')
        print('Reproduced exact report.')
    else:
        sys.stdout.buffer.write(data)
