"""Reproduce the two completed W5 studies from frozen Linux measurements."""
import argparse
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path

from workflow_observation_bound import bound


def verify(profile, root):
    base = 'workflow_fd_' + profile
    train = import_module(base + '.training')
    study = import_module(base + '.study')
    custody = import_module(base + '.check_capture')
    read = study.read
    expected = read(root / 'w5-test-results.json')
    seal = read(root / 'decision-seal.json')
    policy = study.sealed(root, expected['policy_sha256'])
    if (expected['policy_sha256'] != seal['policy_sha256']
            or expected['model_sha256'] != policy['model_sha256']
            or policy['model_sha256'] != seal['model_sha256']
            or expected['thresholds'] != policy['thresholds']):
        raise ValueError('acquisition seal mismatch')
    model = train.load_model(root/'w5-model.json', policy['model_sha256'])
    blind = study.load_partition(root, 'TEST')
    scores = train.probabilities(model, blind)
    answers = read(root/'w5-test-predictions.json')
    records = blind.record()['rows']
    if (study.digest(root/'w5-test-predictions.json') != expected['predictions_sha256']
            or answers['policy_sha256'] != expected['policy_sha256']
            or answers['source_dataset_sha256'] != blind.sha256 or scores.keys() != answers['predictions'].keys()):
        raise ValueError('test predictions do not match frozen source, policy or inventory')
    max_difference = 0.
    for row in records:
        tick = row['tick_id']
        saved = answers['predictions'][tick]
        for code, prob in scores[tick].items():
            ref = saved['probabilities'][code]
            if (ref is None) != (prob is None):
                raise ValueError('refusal mismatch')
            if prob is not None:
                max_difference = max(max_difference, abs(prob - ref))
            methods = {'W5': study.decide(prob, policy['thresholds'][code]), 'always_absent': 0}
            names = {'descriptor_present': study.FEATURE[code]}
            if profile == 'v2':
                names['progress_present'] = study.PROGRESS[code]
            for name, feature in names.items():
                methods[name] = int(row['X'][feature] > 0) if row['source_eligible'] else None
            if any(saved[m][code] != answer for m, answer in methods.items()):
                raise ValueError('decision mismatch')
    if max_difference > 1e-12:
        raise ValueError('probability mismatch')
    audit = custody.audit(root, expected['predictions_sha256'])
    audit_file = 'capture-audit.json' if profile == 'v1' else 'custody-audit.json'
    if audit != read(root / audit_file):
        raise ValueError('independent roster audit mismatch')
    labeled = study.load_partition(root, 'TEST', with_truth=True).record()
    limits = {}
    bound_path = 'w5-vector-bound.json' if profile == 'v1' else 'observability-bound.json'
    saved_bound = read(root / bound_path)
    if profile == 'v1':
        bound_pin, by_code = saved_bound['prediction_sha256'], saved_bound['per_code']
        bound_field = 'oracle_max_hits'
    else:
        bound_pin, by_code = saved_bound['predictions_sha256'], saved_bound['codes']
        bound_field = 'max_hits'
    if bound_pin != expected['predictions_sha256']:
        raise ValueError('bound belongs to different TEST predictions')
    for code in study.CODES:
        absent = set(labeled['provenance']['absent_sessions_by_code'][code])
        for method in study.METHODS:
            metrics = study.evaluate(((study.session(r), r['Y'][code],
                                      answers['predictions'][r['tick_id']][method][code])
                                     for r in labeled['rows']), absent)
            if metrics != expected['metrics'][method][code]:
                raise ValueError('published counts differ')
        limits[code] = bound(labeled['rows'], labeled['feature_names'], code, absent)
        if limits[code]['maximum_detectable_positive_ticks'] != by_code[code][bound_field]:
            raise ValueError('empirical bound differs')
    passed = all(study.criteria(m) and 10*m['hits'] >= 9*m['active'] for m in expected['metrics']['W5'].values())
    counts = dict(ticks=len(records), sessions=len({study.session(row) for row in records}),
                  groups=len({row['component_id'] for row in records}),
                  source_eligible_ticks=sum(row['source_eligible'] for row in records))
    if expected['passed'] is not passed or any(expected[name] != count for name, count in counts.items()):
        raise ValueError('qualification status or test inventory differs')
    return dict(model_sha256=model.sha256, ticks=len(records), max_abs_probability_difference=max_difference,
                gate=passed, bound=limits)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', choices=('v1','v2'))
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.profile, args.root), indent=2))
