"""Audit GUIDE 441 summaries against the fixed plan, 430 and 420 (stdlib only).

No event-level data. These checks do not regenerate the forecasts, retrain,
verify case identities independently of the seals, or refit the bootstrap.
"""
from pathlib import Path
import json
import math


HERE = Path(__file__).resolve().parent
SAMPLES = ('held', 'held_history', 'held_no_shared', 'clean_fit_clean_test')
METHODS = ['full', 'frequency', 'equal', 'bounded', 'loss_ref', 'loss', 'delay_ref', 'delay']
REFERENCES = ('full', 'frequency', 'loss_ref', 'delay_ref')
LEVELS = ('full', 'org_full', 'org_account_full')
PRIMARY = 'bounded-frequency'
STRESS = ('loss-loss_ref', 'delay-delay_ref')
CONTRASTS = (PRIMARY, 'bounded-equal', 'equal-frequency', *STRESS)


def load(name):
    return json.loads((HERE / (name + '.json')).read_bytes())


def check(test, *where):
    if not test:
        raise ValueError(where)


def same(x, y, *where):
    check(math.isclose(x, y, abs_tol=1e-12, rel_tol=0), *where, x, y)


def counts(v, n):
    return len(v) == n and all(type(k) is int and k >= 0 for k in v)


def check_score(v, row, detail, name):
    n, grades = row['n'], row['grades']
    conf = v['confident']
    check(all(counts(c, 3) for c in conf) and list(map(sum, conf)) == grades, name, 'conf')
    hits = [conf[0][0], conf[1][2], conf[2][2]]
    errors = [conf[0][2], conf[1][0], conf[2][0]]
    passes = all(g and 5*h >= 4*g and 20*e <= g
                 for g, h, e in zip(grades, hits, errors, strict=True))
    check(v['passes'] is passes, name, '80/5')
    check(hits[0] <= v['forced_right'] <= n - sum(errors), name, 'forced')
    check(0 <= v['macro_f1'] <= 1 and 0 <= v['org_brier3'] <= 2, name, 'scores')
    check(0 <= v['ece_tp'] <= 1 and v['ece_tp']**2 <= v['brier_tp'] + 1e-12,
          name, 'ECE and TP Brier')
    # Signed residuals for other classes sum to the negative TP residual.
    check(1.5*v['brier_tp'] <= v['brier3'] + 1e-12 <= 2 + 1e-12, name, 'Brier')
    if not detail:
        return
    cm = v['confusion']
    check(all(counts(c, 3) for c in cm) and list(map(sum, cm)) == grades, name, 'cm')
    check(v['forced_right'] == sum(cm[i][i] for i in range(3)), name, 'trace')
    f1 = 0.
    for i, g in enumerate(grades):
        column = sum(c[i] for c in cm)
        f1 += 2*cm[i][i]/max(1, g+column)
        same(v['precision'][i], cm[i][i]/max(1, column), name, 'precision')
        same(v['recall'][i], cm[i][i]/g, name, 'recall')
        same(v['correct_confident'][i], hits[i]/g, name, 'hit rate')
        same(v['wrong_confident'][i], errors[i]/g, name, 'error rate')
        check(conf[i][0] <= cm[i][0] <= g-conf[i][2], name, 'argmax')
    same(v['macro_f1'], f1/3, name, 'F1')
    bins = v['tp_calibration']
    check(len(bins) == 10 and sum(t[0] for t in bins) == n and
          sum(t[2] for t in bins) == grades[0], name, 'calibration totals')
    ece = 0.
    for j, (size, p, tp) in enumerate(bins):
        check(counts((size, tp), 2) and tp <= size, name, 'bin counts')
        if not size:
            check(p is None, name, 'empty bin')
            continue
        check(j/10-1e-12 <= p <= (j+1)/10+1e-12, name, 'bin mean')
        ece += abs(size*p - tp)
    same(v['ece_tp'], ece/n, name, 'ECE')
    for j, col in ((0, 2), (9, 0)):
        size, _, tp = bins[j]
        check(conf[0][col] <= tp and conf[1][col]+conf[2][col] <= size-tp,
              name, 'confidence in outer bins')


def pair_checks(row, ref):
    check(set(row['matches']) == set(LEVELS), 'levels')
    before = min(row['grades'][:2])
    for key in LEVELS:
        x = row['matches'][key]
        old = ref['matches'][key]
        pairs = x['disjoint_pairs']
        check(all(x[f] == old[f] for f in ('groups', 'mixed', 'counts', 'disjoint_pairs')),
              key, '430 cohorts')
        check(x['mixed'] <= pairs <= before and x['mixed'] <= x['groups'] and
              x['groups']+pairs <= sum(x['counts']) and pairs <= min(x['counts']),
              key, 'pair totals')
        before = pairs
        for g, c in zip(row['grades'][:2], x['counts'], strict=True):
            check(c == g if key != LEVELS[-1] else c <= g, key, 'eligible')
        check(set(x['methods']) == set(METHODS), key, 'methods')
        check(x['methods']['full']['tie'] == pairs, key, 'baseline ties')
        for method, t in x['methods'].items():
            if method in REFERENCES:
                check(t == old['methods'][method], key, method, '430 ranks')
            check(counts(t.values(), 6), key, method, 'ranking counts')
            win, lose = t['correct'], t['reverse']
            hit, miss, both = (t[k] for k in ('both_correct_confident',
                                             'both_wrong_confident', 'both_confident'))
            tp, bp, _ = row['scores'][method]['confident']
            check(win+lose+t['tie'] == pairs and hit <= min(win, tp[0], bp[2])
                  and miss <= min(lose, tp[2], bp[0]), key, method, 'rank totals')
            # Both confident but neither jointly right nor jointly wrong means
            # two positive or two negative decisions on this disjoint pairing.
            same_sign = both - hit - miss
            possible = min(tp[0]-hit, bp[0]-miss) + min(tp[2]-miss, bp[2]-hit)
            check(max(0, pairs-tp[1]-bp[1]) <= both <= pairs
                  and 0 <= same_sign <= possible, key, method, 'confident ranks')


def partition(out):
    held, small, large = (out[k] for k in ('held', 'small', 'large'))
    for k in ('n', 'organizations'):
        check(held[k] == small[k]+large[k], k, 'split')
    check(small['organizations'] <= small['n'] <= 10*small['organizations']
          and large['n'] >= 11*large['organizations'], 'org split')
    for method in METHODS:
        h, s, l = (r['scores'][method] for r in (held, small, large))
        check(h['forced_right'] == s['forced_right']+l['forced_right'], method, 'forced')
        for i in range(3):
            for j in range(3):
                check(h['confident'][i][j] == s['confident'][i][j]+l['confident'][i][j],
                      method, 'confidence split')
        for k in ('brier3', 'brier_tp', 'org_brier3'):
            weight = 'organizations' if k.startswith('org') else 'n'
            same(h[k], (s[k]*small[weight]+l[k]*large[weight])/held[weight], method, k)
        # ECE is not additive. Pooling can only decrease the weighted value.
        check(h['ece_tp']*held['n'] <= s['ece_tp']*small['n']+l['ece_tp']*large['n']+1e-7,
              method, 'pooled ECE')
    for pair in CONTRASTS:
        for i in range(3):
            parts = (r['diffs'][pair]['won_tied_lost'][i] for r in (small, large))
            check(held['diffs'][pair]['won_tied_lost'][i] == sum(parts), pair, 'org split')


def verify():
    past, seal, out, ref = map(load, ('seal430', 'seal441', 'results441', 'results430'))
    initial = load('seal420')
    check(out['classes'] == seal['classes'] == ref['classes'] ==
          ['TruePositive', 'BenignPositive', 'FalsePositive'], 'class order')
    check(out['methods'] == seal['methods'] == METHODS, 'methods')
    check(out['confident_columns'] == ['TP', 'unknown', 'not TP'] and
          out['tp_calibration_columns'] == ['n', 'mean_forecast', 'observed_tp'], 'columns')
    for prior in (initial, past):
        for k in ('matched', 'keys'):
            check(prior[k] == seal[k], k)
        for k in ('inputs', 'fitted'):
            check(prior['inputs'][k] == seal[k], k)
    check(seal['fitted'] == [599327, 429359], 'training counts')
    check(seal['blocks'] == out['held']['n'] == past['inputs']['held']['incidents'] == 46650,
          'test count')
    check(out['held']['organizations'] == 889 and
          out['held_history']['n'] == past['inputs']['audit']['has_history'] and
          out['held_no_shared']['n'] + past['inputs']['held']['ambiguous_cases'] == 46650,
          'history and shared alerts')
    for sample in SAMPLES + ('small', 'large'):
        row = out[sample]
        check(counts(row['grades'], 3) and sum(row['grades']) == row['n'] and
              set(row['scores']) == set(METHODS), sample, 'population')
        if sample in SAMPLES:
            old = ref[sample]
            check(all(row[k] == old[k] for k in ('n', 'grades', 'organizations')), sample, '430')
            for m in REFERENCES:
                check(all(row['scores'][m][k] == v for k,v in old['scores'][m].items()),
                      sample, m, '430 metrics')
            pair_checks(row, old)
        for method, v in row['scores'].items():
            check_score(v, row, sample == 'held', (sample, method))
        check(set(row['diffs']) == set(CONTRASTS), sample, 'contrasts')
        for pair, d in row['diffs'].items():
            x, y = (row['scores'][m] for m in pair.split('-'))
            same(d['mean'], x['org_brier3']-y['org_brier3'], sample, pair, 'mean')
            lo, hi = d['ci']
            check(-2 <= lo <= hi <= 2 and counts(d['won_tied_lost'], 3)
                  and sum(d['won_tied_lost']) == row['organizations'], sample, pair, 'interval')
            accept = hi < 0 and x['brier3'] <= y['brier3'] and x['ece_tp'] <= y['ece_tp']
            check(d['meets'] is accept, sample, pair, 'criterion')
    partition(out)
    # Check every sensitivity direction even for combinations beyond PLAN441.
    diffs = out['held']['diffs']
    keep = (diffs[PRIMARY]['meets'] and
            all(out[s]['diffs'][p]['mean'] < 0 for s in SAMPLES for p in (PRIMARY, *STRESS)))
    bounded = out['held']['scores']['bounded']
    pairs = out['held']['matches']['org_account_full']
    check(keep and not bounded['passes'] and not diffs['bounded-equal']['meets'],
          'decision')
    check(sum(v[0] for v in bounded['confident']) == 0 and
          pairs['disjoint_pairs'] == 338 and pairs['methods']['bounded']['both_confident'] == 0,
          'positive calls or pairs')
    print('6 cohorts, 48 scores, 30 contrasts, 96 paired summaries.')
    print('Bounded vs frequency', diffs[PRIMARY])
    print('Probability criterion', keep, '80/5', bounded['passes'],
          'account pairs', pairs['methods']['bounded'])


if __name__ == '__main__':
    verify()
