"""Second check of the saved 326 aggregates via 217B risk groups and 319 pairs.
Run after scoring with GUIDE_Train.csv WORK. No data are written.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import score319
from capture217b import check, update
from score217b import labels_from, risks
from capture326 import NAMES, predictions


def slices(target, folder, report):
    ids, paired, digest, matching = {}, [], sha256(), sha256()
    for index, (key, outputs) in enumerate(predictions(folder)):
        update(digest, [key, outputs])
        ids[tuple(key)] = None
        if index < 244156:
            if index % 2:
                check(one[0] == key[0], 'mixed organizations')
                update(matching, (one, key))
                paired.append((tuple(one), tuple(key)))
            else:
                one = key
    check(index + 1 == len(ids) == 251386 and len(paired) == 122078, 'number of cases')
    check(digest.hexdigest() == report['pins']['predictions'] and matching.hexdigest() ==
          report['pins']['matching'] == json.loads((HERE/'sealed319.json').read_bytes())['matching'],
          'frozen sample')
    grades = labels_from(target, ids)
    selected = [(a, b) if grades[a] == 'TP' else (b, a) for a, b in paired
                if {grades[a], grades[b]} == {'TP', 'BP'}]
    counts = Counter(k[0] for k, _ in selected)
    check((len(selected), len(counts), max(counts.values())) == (1054, 148, 287), 'opposite')
    rest = [p for p in selected if counts[p[0][0]] != 287]
    check(len(rest) == 767, 'trim')
    return grades, selected, rest


def check_pairs(pairs, table, i, saved):
    # Feed the previous scorer its original tuple shape, using support as
    # the matched-observation indicator. Compare both binary decisions and ranks.
    group = []
    baseline = NAMES.index(NAMES[i].split('/')[0]+'/base')
    for a, b in pairs:
        rows = []
        for key in (a, b):
            h, n, k, w = table[key][i]
            h0, n0 = table[key][baseline][:2]
            rows.append([(0, None, h0, n0), None, (k, w, h, n)])
        group.append((a[0], *rows, 0))
    result = score319.compare(group, 2, 0)
    for k in result.keys() & saved.keys():
        check(result[k] == saved[k], '319 metric '+k)
    check(result['different_profile'] == saved['different_w'], 'vote differences')
    check(saved['pairs'] - result['neither'] == saved['either_supported'], 'support')
    check(result['both'] == saved['both_supported'], 'joint support')
    check(saved['tied'] == len(group)-result['ranked']-result['inverted'], 'tied')
    tied_at_start = changed = jointly_unclear = partial = 0
    for _, x, y, _ in group:
        h, n = x[2][2:]
        u, v = y[2][2:]
        same = x[0][2]*y[0][3] == x[0][3]*y[0][2]
        tied_at_start += same
        changed += same and h*v != u*n
        unsure = [n < 20*h < 19*n, v < 20*u < 19*v]
        jointly_unclear += all(unsure)
        partial += any(unsure)
    check((tied_at_start, changed, jointly_unclear, partial) ==
          tuple(saved[k] for k in ('equal_prior', 'equal_prior_changed', 'both_uncertain', 'uncertain')),
          'joint uncertainty')


def audit(path, folder):
    report = json.loads((HERE/'scores326.json').read_bytes())
    grades, opposite, rest = slices(path, folder, report)
    selected = {k for pair in opposite for k in pair}
    table, digest = {}, sha256()
    groups = {name: {g: Counter() for g in ('paired', 'new')} for name in NAMES}
    support = {name: {g: Counter() for g in ('paired', 'new')} for name in NAMES}
    population = {'paired': Counter(), 'new': Counter()}
    for index, (key, outputs) in enumerate(predictions(folder)):
        update(digest, [key, outputs])
        sample = 'paired' if index < 244156 else 'new'
        k = tuple(key)
        grade = grades[k]
        population[sample][grade] += 1
        if k in selected:
            table[k] = outputs
        for name, (h, n, size, w) in zip(NAMES, outputs, strict=True):
            if size > 0:
                support[name][sample][grade] += 1
            if grade in ('TP', 'BP'):
                groups[name][sample][(key[0], int(grade == 'TP'), h, n)] += 1
    check(digest.hexdigest() == report['pins']['predictions'], 'changed during check')
    check(population == report['population'] and set(NAMES) == set(report['variants']), 'coverage')
    for i, name in enumerate(NAMES):
        variant = report['variants'][name]
        for tag in ('paired', 'new'):
            saved = variant[tag]
            group = groups[name][tag]
            risk = risks(group)
            check(risk['n'] == saved['scored'] and risk['orgs'] == saved['scored_orgs'], 'scored')
            for field in ('brier', 'macro_brier', 'ece'):
                check(abs(saved[field]-risk[field]) <= 5.01e-10, field)
            votes = support[name][tag]
            check(votes.total() == saved['supported'] and
                  votes['TP'] + votes['BP'] == saved['scored_supported'], 'case support')
            for label, y in (('BP', 0), ('TP', 1)):
                expected = Counter(total=0, correct=0, wrong=0, uncertain=0,
                                   forced_correct=0, supported=votes[label])
                for (_, z, h, n), m in group.items():
                    if z != y:
                        continue
                    expected['total'] += m
                    confidence = h if y else n-h
                    outcome = ('correct' if confidence*20 >= 19*n else
                               'wrong' if confidence*20 <= n else 'uncertain')
                    expected[outcome] += m
                    if (2*h >= n) == y:
                        expected['forced_correct'] += m
                check(dict(expected) == saved['by_grade'][label], 'grade totals')
        check_pairs(opposite, table, i, variant['opposite'])
        check_pairs(rest, table, i, variant['rest'])
    print('Verified', len(NAMES), 'variants,', len(grades), 'cases,', len(opposite), len(rest), 'pairs')


if __name__ == '__main__':
    check(len(sys.argv) == 3, 'GUIDE_Train.csv WORK')
    audit(Path(sys.argv[1]), Path(sys.argv[2]))
