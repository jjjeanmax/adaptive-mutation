"""Chronology check for frozen 338. python -I -B pair338.py GUIDE_Train.csv [--write]

The lag belongs to prior reference verdicts. The separation of the two test
incidents is measured from their first observations, never a release time.
"""
from collections import Counter
from datetime import date
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from stage338 import restore, folder, pairs
from capture338 import forecasts, verify, LOCK, NAMES
from capture217b import check, save
from score217b import labels_from

DAY = 86400 * 1000000
METHODS = ('activity', 'bag', 'order', 'loss', 'cal_activity', 'cal_order')
OUT = HERE / 'pair338.json'
REF = HERE / 'score338.json'


def grade(p, forced=False):
    if forced:
        return 'TP' if p >= 0.5 else 'BP'
    return 'TP' if p >= 0.95 else 'BP' if p <= 0.05 else 'uncertain'


def result(row, forced=False):
    x, y = (grade(p, forced) for p in row)
    if 'uncertain' in (x, y):
        return 'uncertain'
    return 'same' if x == y else 'correct' if x == 'TP' else 'reverse'


def ranking(row):
    a, b = row
    return 'right' if a > b else 'wrong' if a < b else 'tie'


def tabulate(rows):
    counts = dict(n=len(rows), order=Counter(map(ranking, rows)), matrix={}, gates={})
    for i, (truth, other) in enumerate((('TP', 'BP'), ('BP', 'TP'))):
        matrix = Counter(grade(row[i]) for row in rows)
        matrix['n'] = len(rows)
        counts['matrix'][truth] = matrix
        counts['gates'][truth] = bool(rows) and matrix[truth] * 5 >= len(rows)*4 and matrix[other]*20 <= len(rows)
    for tag in ('strict', 'forced'):
        values = Counter(result(row, tag=='forced') for row in rows)
        counts[tag] = {k:values[k] for k in ('correct','reverse','same','uncertain')}
    return counts


def band(dt):
    return 'le1' if dt <= DAY else 'gt1_le7' if dt <= 7*DAY else 'gt7'


def population(cases, truth, groups, ref):
    order, selected = Counter(), []
    for a, b in groups:
        check(a[0] == b[0] and cases[a][2:] == cases[b][2:] and cases[a][3], 'unmatched pair')
        ta, tb = cases[a][0], cases[b][0]
        check(ta != tb, 'same timestamp')
        left, right = (a,b) if ta < tb else (b,a)
        direction = truth[left]+'_'+truth[right]
        order[direction] += 1
        if direction in ('BP_TP','TP_BP'):
            pos, neg = (left,right) if truth[left]=='TP' else (right,left)
            selected.append((pos, neg, direction, abs(tb-ta)))
    check(order == ref['ordered'] and len(selected) == ref['mixed'] == 1054, 'chronological totals')
    check(len({k for row in selected for k in row[:2]}) == len(selected)*2, 'case reuse')
    return selected


def categories(rows):
    groups = {'all':list(range(len(rows)))}
    for i, (_, _, d, gap) in enumerate(rows):
        for label in (d, band(gap), d+'/'+band(gap)):
            groups.setdefault(label, []).append(i)
    return groups


def summarize(series, indexes):
    wins = {}
    for name, vec in series.items():
        counts = Counter(ranking(vec[i]) for i in indexes)
        wins[name] = dict(right=counts['right'], wrong=counts['wrong'], tie=counts['tie'],
                          both=sum(result(vec[i])=='correct' for i in indexes))
    for left, right in [('order','bag'), ('order','activity'), ('cal_order','cal_activity')]:
        change = Counter(int(ranking(series[left][i])=='right')-int(ranking(series[right][i])=='right')
                         for i in indexes)
        wins[left+'_minus_'+right] = dict(gains=change[1], losses=change[-1])
    return wins


def run(path):
    fingerprint = sha256(REF.read_bytes()).hexdigest()
    ref = json.loads(REF.read_bytes())
    seal = verify()
    check(tuple(NAMES)==METHODS and sha256(LOCK.read_bytes()).hexdigest()==ref['seal'], 'seal')
    (prior, ends, cases), digest = restore(folder())
    check(digest == seal['cache'], 'cache')
    del prior, ends
    groups = pairs(cases)
    truth = labels_from(path, cases)
    check(Counter(truth.values()) == ref['cases'], 'case totals')
    rows = population(cases, truth, groups, ref['composition'])
    times = [cases[k][0] for row in rows for k in row[:2]]
    del cases, groups
    orgs = Counter(a[0] for a, _, _, _ in rows)
    check(len(orgs)==ref['composition']['mixed_orgs'] and max(orgs.values())==ref['composition']['peak'],
          'organizations')
    trimmed = [i for i, (a, _, _, _) in enumerate(rows) if orgs[a[0]] < max(orgs.values())]
    check(len(trimmed)==ref['composition']['remaining'], 'trim')
    subsets = categories(rows)
    coverage, outputs, vectors = {}, {}, {}
    for tag, idx in subsets.items():
        gaps = [rows[i][3] for i in idx]
        coverage[tag] = dict(n=len(idx), orgs=len({rows[i][0][0] for i in idx}),
                             median_hours=round(median(gaps)*24/DAY, 4))
    for lag in (1, 7):
        raw = forecasts(lag)
        check(raw.keys()==truth.keys(), 'population mismatch')
        series = {name:[(raw[tp][j], raw[bp][j]) for tp,bp,_,_ in rows]
                  for j,name in enumerate(METHODS)}
        del raw
        vectors[lag] = series
        expected = ref['lag'][str(lag)]
        for name, vec in series.items():
            check(all(0 <= p <= 1 for pair in vec for p in pair), 'probability')
            check(tabulate(vec)==expected['methods'][name]['pairs'] and
                  tabulate([vec[i] for i in trimmed])==expected['methods'][name]['trim'], 'paired totals')
        outputs[lag] = {tag:summarize(series, idx) for tag, idx in subsets.items()}
        for tag, vals in outputs[lag]['all'].items():
            if '_minus_' in tag:
                contrast = expected['mixed']['right']['contrasts'][tag]
                check((vals['gains'], vals['losses']) == (contrast['wins'], contrast['losses']), 'rank changes')
    strict = [{i for i, pair in enumerate(vectors[1][name]) if result(pair)=='correct'}
              for name in ('cal_activity', 'cal_order')]
    shared = strict[0] & strict[1]
    overlap = dict(shared=len(shared), either=len(strict[0] | strict[1]),
                   chronology=Counter(rows[i][2] for i in shared), distance=Counter(band(rows[i][3]) for i in shared))
    for lag, series in vectors.items():
        overlap['lag'+str(lag)] = {k:dict(rank=Counter(ranking(v[i]) for i in shared),
            decisions=Counter(grade(v[i][0])+'_'+grade(v[i][1]) for i in shared)) for k,v in series.items()}
    check(seal==verify() and sha256(REF.read_bytes()).hexdigest()==fingerprint, 'changed during replay')
    return dict(seal=ref['seal'], reference=fingerprint, coverage=coverage, strict_overlap=overlap,
                first_observation_utc_date_range=[date.fromordinal(t//DAY).isoformat()
                                                 for t in (min(times), max(times))], lag=outputs)


if __name__ == '__main__':
    check(len(sys.argv) in (2,3) and sys.argv[2:] in ([], ['--write']), 'GUIDE_Train.csv [--write]')
    save(OUT, run(Path(sys.argv[1])), bool(sys.argv[2:]))
