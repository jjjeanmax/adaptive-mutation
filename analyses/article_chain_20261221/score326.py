"""Aggregate committed GUIDE predictions. No incident or organization keys leave RAM."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture326 import NAMES, predictions
from capture217b import check, save, update
from score217b import labels_from

OUT = HERE / 'scores326.json'
PAIRED, NEW = 244156, 7230
TARGET = {'TP': 1, 'BP': 0}
BASES = ('d1/base', 'd7/base')


def stream(folder):
    for key, row in predictions(folder):
        check(len(key) == 2 and all(type(v) is int for v in key), 'key')
        check(len(row) == len(NAMES), 'variant count')
        for name, item in zip(NAMES, row, strict=True):
            check(len(item) == 4 and all(type(v) is int for v in item), 'vote fields')
            h, n, k, w = item
            check(n > 0 and 0 <= h <= n and abs(w) <= k, 'vote bounds')
            if name in BASES:
                check(k == w == 0, 'base votes')
        yield tuple(key), row


def verify(folder):
    # Exhaust and authenticate the entire forecast stream before reading a grade.
    check(len(set(NAMES)) == len(NAMES) and set(BASES) <= set(NAMES), 'variants')
    keys = {}
    joint, matching = sha256(), sha256()
    previous, seen, fresh = None, set(), set()
    for i, (key, row) in enumerate(stream(folder)):
        check(key not in keys, 'duplicate case')
        keys[key] = None
        update(joint, (key, row))
        if i < PAIRED:
            seen.add(key[0])
            if i % 2:
                check(previous[0] == key[0], 'pair organizations')
                update(matching, (previous, key))
            else:
                previous = key
        else:
            fresh.add(key[0])
    check(len(keys) == PAIRED + NEW and len(fresh) == 1715 and not fresh & seen, 'coverage')
    check(matching.hexdigest() == json.loads((HERE/'sealed319.json').read_bytes())['matching'],
          'pair order')
    return keys, dict(predictions=joint.hexdigest(), matching=matching.hexdigest())


def decision(h, n):
    if 20*h <= n:
        return 0
    if 20*h >= 19*n:
        return 1
    return None


class Cases:
    def __init__(self):
        self.by_grade = {label: Counter(total=0, correct=0, wrong=0, uncertain=0,
                                        forced_correct=0, supported=0) for label in TARGET}
        self.by_org = defaultdict(lambda: [0, 0.])
        self.by_bin = [[0, 0., 0] for _ in range(10)]
        self.all_support = self.scored_support = 0

    def add(self, org, grade, item):
        h, n, k, w = item
        self.all_support += k > 0
        if grade not in TARGET:
            return
        y = TARGET[grade]
        self.scored_support += k > 0
        actual = decision(h, n)
        g = self.by_grade[grade]
        g['total'] += 1
        g['supported'] += k > 0
        g['uncertain' if actual is None else 'correct' if y == actual else 'wrong'] += 1
        g['forced_correct'] += (2*h >= n) == y
        p = h/n
        row = self.by_org[org]
        row[0] += 1
        row[1] += (p - y)**2
        cell = self.by_bin[min(9, 10*h//n)]
        cell[0] += 1
        cell[1] += p
        cell[2] += y

    def report(self, population):
        scored = sum(population[g] for g in TARGET)
        check(sum(m for m, _ in self.by_org.values()) == scored > 0, 'risk coverage')
        for grade, row in self.by_grade.items():
            check(row['total'] == population[grade] == row['correct'] + row['wrong'] +
                  row['uncertain'], 'by-grade partition')
        thresholds = {grade: dict(enough=5*r['correct'] >= 4*r['total'] > 0,
                                  safe=20*r['wrong'] <= r['total'])
                      for grade, r in self.by_grade.items()}
        return dict(total=sum(population.values()), scored=scored, by_grade=self.by_grade,
                    thresholds=thresholds,
                    scored_orgs=len(self.by_org), supported=self.all_support,
                    scored_supported=self.scored_support,
                    brier=round(sum(e for _, e in self.by_org.values())/scored, 9),
                    macro_brier=round(sum(e/m for m, e in self.by_org.values())/len(self.by_org), 9),
                    ece=round(sum(abs(p-y) for _, p, y in self.by_bin)/scored, 9))


def compare(group, index):
    count = Counter()
    base = NAMES.index(NAMES[index].split('/')[0]+'/base')
    for _, tp, bp in group:
        h, n, k, w = tp[index]
        u, v, j, z = bp[index]
        a, b = tp[base][:2]
        c, d = bp[base][:2]
        equal = a*d == b*c
        left, right = decision(h, n), decision(u, v)
        count['pairs'] += 1
        count['both_strict'] += left == 1 and right == 0
        count['reversed_strict'] += left == 0 and right == 1
        count['uncertain'] += left is None or right is None
        count['both_uncertain'] += left is None and right is None
        count['same_strict'] += left is not None and left == right
        count['both_forced'] += 2*h >= n and 2*u < v
        count['reversed_forced'] += 2*h < n and 2*u >= v
        count['ranked'] += h*v > u*n
        count['inverted'] += h*v < u*n
        count['tied'] += h*v == u*n
        count['tp_supported'] += k > 0
        count['bp_supported'] += j > 0
        count['both_supported'] += min(k, j) > 0
        count['either_supported'] += max(k, j) > 0
        count['different_w'] += w != z
        count['different_prior'] += not equal
        count['equal_prior'] += equal
        count['equal_prior_changed'] += equal and h*v != u*n
        count['equal_prior_supported'] += equal and max(k, j) > 0
        count['both_forced_equal_prior'] += equal and 2*h >= n and 2*u < v
        count['both_strict_equal_prior'] += equal and left == 1 and right == 0
        count['neither'] += max(k, j) == 0
        count['one_only'] += (k == 0) != (j == 0)
        count['both'] += min(k, j) > 0
        for label, y, result, force in (('tp', 1, left, 2*h >= n), ('bp', 0, right, 2*u >= v)):
            count[label+'_correct'] += result == y
            count[label+'_wrong'] += result == 1-y
            count[label+'_uncertain'] += result is None
            count[label+'_forced_correct'] += force == y
    check(count['pairs'] == count['both_strict'] + count['reversed_strict'] +
          count['uncertain'] + count['same_strict'] == count['ranked'] + count['inverted'] +
          count['tied'] == len(group), 'pair partition')
    return count


def baseline(result, history, days):
    prior, = (v for v in history['variants'] if v['observation'] == 'initial'
              and v['microseconds'] == 0 and v['history_days'] == days)
    current = result['paired']
    check(all(current[k] == prior[k] for k in ('brier', 'ece')), '319 risk')
    for grade in TARGET:
        check(all(current['by_grade'][grade][k] == v for k, v in prior['by_grade'][grade].items()),
              '319 grades')
    for target, source in [('opposite', 'opposite'), ('rest', 'without_largest')]:
        for k, v in prior[source].items():
            if k in result[target]:
                check(result[target][k] == v, '319 pair metrics')


def checks(base, candidate):
    flags = {}
    for tag in ('paired', 'new'):
        left, right = base[tag], candidate[tag]
        for field in ('brier', 'macro_brier', 'ece'):
            flags[tag+'/'+field] = (right[field] <= left[field] if field == 'ece'
                                     else right[field] < left[field])
        for grade in TARGET:
            flags[tag+'/'+grade] = (right['by_grade'][grade]['wrong'] <=
                                    left['by_grade'][grade]['wrong'])
    for tag in ('opposite', 'rest'):
        left, right = base[tag], candidate[tag]
        flags[tag+'/both'] = right['both_strict'] > left['both_strict']
        flags[tag+'/reversed'] = right['reversed_strict'] <= left['reversed_strict']
        for grade in ('tp_wrong', 'bp_wrong'):
            flags[tag+'/'+grade] = right[grade] <= left[grade]
    return flags


def run(path, folder):
    keys, seals = verify(folder)
    grades = labels_from(path, keys)
    history = json.loads((HERE/'score319.json').read_bytes())
    population = {'paired': Counter(), 'new': Counter()}
    counters = {tag: [Cases() for _ in NAMES] for tag in population}
    pairs, digest = [], sha256()
    for i, (key, row) in enumerate(stream(folder)):
        update(digest, (key, row))
        org, grade = key[0], grades[key]
        cohort = 'paired' if i < PAIRED else 'new'
        population[cohort][grade] += 1
        for acc, item in zip(counters[cohort], row, strict=True):
            acc.add(org, grade, item)
        if i < PAIRED:
            if not i % 2:
                previous = grade, row
            elif {previous[0], grade} == set(TARGET):
                tp, bp = (row, previous[1]) if grade == 'TP' else (previous[1], row)
                pairs.append((org, tp, bp))
    check(digest.hexdigest() == seals['predictions'], 'forecasts changed')
    check(population['paired'] == history['population'] and population['new'] ==
          json.loads((HERE/'score208.json').read_bytes())['summary']['coverage'], 'grade coverage')
    orgs = Counter(row[0] for row in pairs)
    leader, size = orgs.most_common(1)[0]
    check((len(pairs), len(orgs), size) == (1054, 148, 287), 'opposite cohort')
    rest = [item for item in pairs if item[0] != leader]
    check(len(rest) == 767, 'trimmed cohort')
    variants = {}
    for j, name in enumerate(NAMES):
        result = {g: counters[g][j].report(population[g]) for g in population}
        result.update(opposite=compare(pairs, j), rest=compare(rest, j))
        if name in BASES:
            baseline(result, history, 1 if name == 'd1/base' else 7)
        variants[name] = result
    criteria = {d: checks(variants[d+'/base'], variants[d+'/all']) for d in ('d1', 'd7')}
    stamps = ('score326.py', 'capture326.py', 'score217b.py', 'score319.json', 'score208.json')
    seals['files'] = {f: sha256((HERE/f).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
                      for f in stamps}
    return dict(pins=seals, population=population, organizations=dict(new=1715, opposite=len(orgs),
                rest=len(orgs)-1), largest=size, variants=variants, checks=criteria)


if __name__ == '__main__':
    check(len(sys.argv) in (3, 4) and sys.argv[3:] in ([], ['--write']), 'GUIDE_Train.csv WORK [--write]')
    save(OUT, run(Path(sys.argv[1]), Path(sys.argv[2])), len(sys.argv) == 4)
