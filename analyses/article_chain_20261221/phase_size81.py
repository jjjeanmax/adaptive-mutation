"""Post-hoc sensitivity check. Refit the shares model without size information.

Does not change the result, thresholds, or calibration of the original replay.
No class chosen here is forwarded to the actuator.
"""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_replay.replay import (FEATURES, GRID, PROFILES, SupervisedStateEstimator,
                                 check, labelled, metrics, project, runs, stream,
                                 targets, threadpool_limits)
from phase_observations import INDEX, SYMBOLS


def remove_size(events):
    # Rebuild symbols before computing repeat statistics and maxima. Deleting
    # only the columns in the model matrix would leave size information there.
    for t, j in events:
        s = SYMBOLS[j]
        yield t, j if s[0] == 'auth' else INDEX[s[:-1] + (0,)]


def study(root):
    train = [r for r in runs(root, 'r05') if r['split'] == 'train']
    rows = [item for r in train for _, item in labelled(r, list(remove_size(stream(r))))]
    model = SupervisedStateEstimator(FEATURES, C=.25).fit(rows)
    test = runs(root, 'r06')
    normal = json.loads((LAB/'phase_replay'/'result.json').read_bytes())
    result = {}
    for p in PROFILES:
        cohort = [r for r in test if r['profile'] == p]
        observed = []
        for r in cohort:
            features = [(None, x) for _, x, _ in project(list(remove_size(stream(r))), GRID)]
            scores = model.predict_proba(features)
            y, changes = zip(*targets(r, GRID))
            observed.append(dict(y=y, changes=changes, normal=r['scenario'] == 0,
                                 pred={'masked': (scores.argmax(1), scores)}))
        summary = metrics(observed, 'masked')
        before = normal[p]['methods']['shares']['all']
        on_s0 = [int(q) for row in observed if row['normal'] for q in row['pred']['masked'][0]]
        check(summary['n'] == before['n'] == 8640 and len(on_s0) == 1440, 'population')
        result[p] = dict(all=summary, transition=metrics(observed, 'masked', 'transition'),
                         s0_false_active=sum(q != 0 for q in on_s0),
                         delta_by_phase={k: v['correct'] - before['phases'][k]['correct']
                                         for k, v in summary['phases'].items()})
    return result


if __name__ == '__main__':
    with threadpool_limits(limits=1):
        output = study(Path(sys.argv[1]))
    for key, row in output.items():
        print(key, row['all']['correct'], row['all']['macro_f1'], row['s0_false_active'],
              row['transition']['correct'], row['delta_by_phase'])
    if len(sys.argv) == 3:
        with Path(sys.argv[2]).open('x', encoding='utf8') as out:
            json.dump(output, out, sort_keys=True, indent=2, allow_nan=False)
            out.write('\n')
    else:
        stored = json.loads((HERE/'phase_size81.json').read_bytes())
        for p in PROFILES:
            for part in ('all','transition'):
                check(stored[p][part]['confusion'] == output[p][part]['confusion'], 'matrix changed')
            for k in ('s0_false_active','delta_by_phase'):
                check(stored[p][k] == output[p][k], 'diagnostic changed')
