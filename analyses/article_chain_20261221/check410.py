"""Offline cross-check without the projection or scoring implementation."""
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path


D = Path(__file__).resolve().parent


def verify(ok):
    if not ok:
        raise ValueError('independent count mismatch')


def fingerprint(path):
    return sha256((D / path).read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def read_csv(path):
    with (D / path).open(encoding='utf8') as f:
        rows = list(csv.DictReader(f))
    out = {r['id']: r for r in rows}
    verify(len(out) == len(rows) == 43)
    return out


def check():
    sealed = json.loads((D / 'forecasts410.json').read_bytes())
    summary = json.loads((D / 'results410.json').read_bytes())
    verify(fingerprint('forecasts410.json') == summary['sha256'] ==
           '32c1c6ffca4d6bb7c38e2e042e90e05f98c3b41481b15e01b4c179c66c0b44d7')
    verify(fingerprint('outcomes410.csv') == summary['sources'])
    for path, digest in sealed['inputs'].items():
        verify(fingerprint(path) == digest)
    facts = read_csv('features410.csv')
    outcomes = read_csv('outcomes410.csv')
    verify(facts.keys() == outcomes.keys())
    target = {k: v['disposition'] for k, v in outcomes.items()}
    verify(target.pop('22dnu48') == 'mixed')
    verify(Counter(target.values()) == dict(mixed=2, indeterminate=1,
                                            criticism=21, no_criticism=18))
    verify(target.keys() == sealed['docket'].keys())
    predictions = {}
    for k in target:
        f = facts[k]
        supports = f['kind'] in {'OTHER', 'CURRENT', 'REVIEW'} and f['task'] == 'Y'
        rules_out = f['kind'] in {'MISTAKE', 'EXPIRED'} and f['task'] == 'N'
        link = {'?': 3, 'N': 2, 'Y': 1}[f['link']]
        pred = dict(relation=link, task=1 if supports else 2 if rules_out else 3,
                    open=1 if supports else 3, late=3, strict=3, lost=3)
        verify(pred == sealed['docket'][k])
        predictions[k] = pred
    nonempty = {k for k in facts if facts[k]['section_sha256'] != sha256(b'').hexdigest()}
    verify(summary['available'] == len(nonempty) == 35)
    arms = {'all_homogeneous': set(target), 'only_available': nonempty,
            'ambiguous_excluded': set(target) - {'23dnu41'}}
    for cut, pool in arms.items():
        for label, desired in (('criticism', 2), ('no_criticism', 1)):
            indices = [k for k in target if target[k] == label and k in pool]
            expected = summary[cut][label]
            verify(len(indices) == expected['n'])
            for method in expected['methods']:
                vals = Counter(predictions[k][method] for k in indices)
                verify(expected['methods'][method] ==
                       dict(correct=vals[desired], uncertain=vals[3], wrong=vals[3-desired]))
            outcomes_by_code = {desired:'correct', 3:'uncertain', 3-desired:'wrong'}
            transitions = Counter('_'.join(outcomes_by_code[predictions[k][variant]]
                                            for variant in ('relation', 'task'))
                                  for k in indices)
            verify(expected['relation_to_task'] == transitions)
    verify([x['single_window'] for x in sealed['seen']] == [1]*5 + [2]*3)
    print('43 cases, 42 unseen projections, 3 cuts, 6 rules, 8 illustrative dates OK')


if __name__ == '__main__':
    check()
