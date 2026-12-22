"""Post-hoc control. Does the outcome depend on task comparison or just text availability?"""
from collections import Counter
import argparse
from fractions import Fraction
import json
from pathlib import Path

if __package__:
    from . import audit
else:
    import audit


def mask(observed):
    output = {}
    for key, ((calls, status), digest) in observed.items():
        if status in ('absent','present','mixed'):
            status = 'readable'
        else:
            audit.require(status in ('unparsed','unavailable'), 'unexpected text status')
        output[key] = (calls,status),digest
    return output


def compare(keys, predictions, truth):
    a, b = predictions
    counts = Counter(dict.fromkeys(('fixed','worsened','same_decision','changed_score'),0))
    for k in keys:
        left, right = a[k], b[k]
        counts['changed_score'] += left != right
        if (left >= Fraction(1,2)) == (right >= Fraction(1,2)):
            counts['same_decision'] += 1
        elif (right >= Fraction(1,2)) == truth[k][0]:
            counts['fixed'] += 1
        else:
            counts['worsened'] += 1
    return dict(counts)


def results(labels, scores, observed):
    keys = sorted(k for k in scores['availability'] if k in labels)
    result = audit.matrix((scores['availability'][k], labels[k][0]) for k in keys)
    for left,right in [('action','availability'),('availability','assignment')]:
        result[left+'_to_'+right] = compare(keys,(scores[left],scores[right]),labels)
    result['by_status'] = {status:compare([k for k in keys if observed[k][0][1]==status],
                                         (scores['availability'],scores['assignment']),labels)
                           for status in sorted({observed[k][0][1] for k in keys})}
    return result


def report(data):
    contexts, observed, labels, _ = audit.prepare(data)
    hidden = mask(observed)
    total = {field:{} for field in ('action','availability','assignment')}
    folds = {}
    for source in sorted(audit.SOURCES):
        train, held = audit.split(contexts,source)
        training = {k:v for k,v in labels.items() if k[0] in train}
        a, seal = audit.forecast(train,held,observed,training)
        b, control = audit.forecast(train,held,hidden,training)
        audit.require(a.keys()==b.keys() and all(a[k][0][:2]==b[k][0][:2] for k in a),
                      'control changed lower predictors')
        fold = dict(action={k:v[0][1] for k,v in a.items()},
                    availability={k:v[0][2] for k,v in b.items()},
                    assignment={k:v[0][2] for k,v in a.items()})
        for name, scores in fold.items():
            total[name].update(scores)
        folds[source] = dict(predictions_sha256=seal, control_sha256=control,
                             test=results(labels,fold,observed))
    audit.require(all(x.keys()==observed.keys() for x in total.values()),'missing forecasts')
    return dict(source_sha256=audit.PIN, folds=folds, all=results(labels,total,observed))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify',action='store_true')
    parser.add_argument('--file',type=Path)
    args = parser.parse_args()
    output = report(audit.pinned(args.file))
    if args.verify:
        audit.require(output==json.loads(Path(__file__).with_suffix('.json').read_bytes()),
                      'control mismatch')
        print('OK',output['all']['n'],'labels')
    else:
        print(json.dumps(output,indent=2,sort_keys=True))
