"""Count repeat false alarms on the same held-out benign windows, without tuning on test."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import tempfile

import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
import external_ctu_idseval as ctu


def require(ok, message):
    if not ok:
        raise ValueError(message)


def summarize(matrix, group_ids):
    count = matrix.sum(axis=0)
    hits = count > 0
    per_group = []
    for group in sorted(set(group_ids)):
        mask = group_ids == group
        per_group.append(dict(windows=int(mask.sum()), any_alarm=int(hits[mask].sum()),
                              all_six=int((count[mask] == 6).sum())))
    return dict(decisions=int(matrix.size), alarms=int(count.sum()),
                windows=int(len(count)), at_least_once=int(hits.sum()),
                every_time=int((count == 6).sum()), recurrence=dict(sorted(Counter(map(str, count)).items())),
                sources=sorted(per_group, key=lambda g: (-g['windows'], -g['any_alarm'], -g['all_six'])))


def score(path):
    # The reference evaluator's branch for the last, benign-only detector
    # uses a pooled calibration threshold. Preserve its exact decision rule.
    with tempfile.TemporaryDirectory() as work:
        ref = ctu.evaluate(path, Path(work)/'report.json')
    rows, _, _ = ctu.load_archive(path)
    groups = sorted({r['source_group'] for r in rows if r['label'] == 0})
    np.random.default_rng(20261104).shuffle(groups)
    design = ref['calibration_design']
    begin = design['training_source_groups']
    end = begin + design['calibration_source_groups']
    benign = [r for r in rows if r['label'] == 0]
    train, cal, test = [[r for r in benign if r['source_group'] in ids]
                        for ids in (groups[:begin], groups[begin:end], groups[end:])]
    require([len(x) for x in (train, cal, test)] == [design[k+'_windows'] for k in
            ('training', 'calibration', 'test')], 'group allocation changed')
    sources = np.array([r['source_group'] for r in test])

    def features(group):
        return np.array([[r['features'][k] for k in ctu.FEATURES] for r in group])

    masks = {k: [] for k in ('fixed_0_5', 'benign_calibrated')}
    folds = []
    scores = []
    labels = []
    for fold in ref['folds']:
        held = fold['held_out_capture']
        bad = [r for r in rows if r['label'] and r['capture'] != held]
        examples = train+bad if held == 'BENIGN_SOURCE_GROUP_HOLDOUT' else bad+train
        model = ctu.make_pipeline(ctu.StandardScaler(),
                                  ctu.LogisticRegression(max_iter=3000, class_weight='balanced', C=0.2))
        model.fit(features(examples), [r['label'] for r in examples])
        positives = [r for r in rows if r['label'] and r['capture'] == held]
        test_rows = positives+test
        prob = model.predict_proba(features(test_rows))[:, 1]
        y = np.array([r['label'] for r in test_rows])
        scores.extend(prob)
        labels.extend(y)
        raw = prob[len(positives):]
        result = dict(positive_windows=fold['malicious'], benign_windows=len(test))
        for mode, threshold in [('fixed_0_5', 0.5), ('benign_calibrated', fold['benign_calibrated']['threshold'])]:
            mask = raw >= threshold
            outcome = fold[mode]['confusion']
            require(mask.sum() == outcome['fp'] and len(mask) == outcome['tn']+outcome['fp'],
                    'reference confusion matrix not reproduced')
            require(sum(prob[:len(positives)] >= threshold) == outcome['tp']
                    and len(positives) == outcome['tp']+outcome['fn'], 'positive fold differs')
            masks[mode].append(mask)
            result[mode] = dict(false_alarm=outcome['fp'], detected=outcome['tp'], missed=outcome['fn'])
        folds.append(result)
    require(len(folds) == 6, 'changed test structure')
    votes = {name: np.stack(data) for name, data in masks.items()}
    a, b = [v.any(axis=0) for v in votes.values()]
    curve = reliability(np.array(scores), np.array(labels))
    require(abs(curve['brier']-ref['pooled_out_of_capture_benign_calibrated']['brier']) < 1e-10,
            'pooled scores not reproduced')
    return dict(sha256=ref['dataset_archive_sha256'], scope='binary_flow_only', folds=folds,
                reliability=curve,
                shared_benign_windows=int((a & b).sum()), fixed_only=int((a & ~b).sum()),
                calibrated_only=int((~a & b).sum()),
                distinct_benign_source_groups=len(set(sources)),
                repeats={name: summarize(v, sources) for name, v in votes.items()})


def reliability(scores, labels):
    """Fixed tenths. Round only the reported means, never classification scores."""
    bins = []
    total = 0.0
    classes = np.searchsorted(np.arange(1, 10)/10, scores, side='right')
    for k in range(10):
        chosen = classes == k
        n = int(chosen.sum())
        if n:
            mean = float(scores[chosen].mean())
            actual = int(labels[chosen].sum())
            total += abs(mean*n-actual)
            bins.append(dict(tenth=k, n=n, actual=actual, mean_score=round(mean, 10)))
    return dict(n=len(labels), bins=bins, ece=round(total/len(labels), 11),
                brier=round(float(np.mean((scores-labels)**2)), 11))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, default=LAB/'data/ctu-idseval6-zeek.zip')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.archive)
    if args.verify:
        require(json.loads((HERE/'ctu_repeats.json').read_bytes()) == result, 'repeat counts differ')
        print('six repeated evaluations matched')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
