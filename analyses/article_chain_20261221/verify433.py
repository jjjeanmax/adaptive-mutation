"""Verify the saved 433 aggregates. Never process individual alerts here."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify420 import check, equal, check_scores, LEVELS, counts

MODELS = ['full', 'frequency', 'stream', 'plain', 'loss_ref', 'loss', 'delay_ref', 'delay']
CONTROL = ['full', 'frequency', 'loss_ref', 'delay_ref']
DIFFS = {'stream-frequency', 'plain-frequency', 'stream-plain', 'loss-loss_ref',
         'delay-delay_ref', 'loss-stream', 'delay-stream'}


def load(name):
    return json.loads((HERE/name).read_bytes())


def verify():
    old, proof = load('results430.json'), load('seal430.json')
    out, seal = load('results433.json'), load('seal433.json')
    check(out['classes'] == seal['classes'] == old['classes'], 'classes')
    check(out['methods'] == seal['methods'] == MODELS, 'methods')
    for key in ('keys', 'matched'):
        check(proof[key] == seal[key], key)
    for key, value in seal['stats'].items():
        check(proof['inputs'][key] == value, 'input', key)
    audit = seal['audit']
    check(audit['alerts'] == seal['stats']['held']['alerts'] == 180875, 'coverage')
    check(0 < audit['cohorts'] <= audit['alerts'] and
          0 <= audit['skipped_in_loss'] <= audit['alerts'], 'stream')
    check(out['held']['n'] == seal['blocks'] == 46650, 'total')
    for sample in ('held', 'held_no_shared', 'clean_fit_clean_test', 'held_history', 'small', 'large'):
        row = out[sample]
        ref = old.get(sample)
        if ref:
            for k in ('n', 'grades', 'organizations'):
                check(row[k] == ref[k], sample, k)
        check(set(row['scores']) == set(MODELS), sample, 'methods')
        for method, stats in row['scores'].items():
            if sample == 'held':
                check_scores(stats, row['n'], row['grades'], (sample, method))
            if ref and method in CONTROL:
                for k, v in ref['scores'][method].items():
                    check(equal(stats[k], v), sample, method, k)
            cm = stats['confident']
            check(list(map(sum, cm)) == row['grades'], sample, method, 'counts')
            expected = all(sum(r)>0 and 5*r[2 if i else 0]>=4*sum(r) and
                           20*r[0 if i else 2]<=sum(r) for i,r in enumerate(cm))
            check(stats['passes'] == expected, sample, method, 'thresholds')
        check(set(row['diffs']) == DIFFS, 'comparisons')
        for pair, d in row['diffs'].items():
            a, b = [row['scores'][m] for m in pair.split('-')]
            check(equal(d['mean'], a['org_brier3'] - b['org_brier3']), sample, pair)
            lo, hi = d['ci']
            check(-2 <= lo <= hi <= 2, sample, 'CI')
            check(d['meets'] == (hi < 0 and a['brier3'] <= b['brier3'] and
                                 a['ece_tp'] <= b['ece_tp']), sample, 'rule')
            check(sum(d['won_tied_lost']) == row['organizations'], sample, 'org count')
        if ref is None:
            continue
        for level in LEVELS:
            match, orig = row['matches'][level], ref['matches'][level]
            for k in ('counts', 'mixed', 'groups', 'disjoint_pairs'):
                check(match[k] == orig[k], sample, level, k)
            for m in MODELS:
                v = match['methods'][m]
                check(counts(v.values(), 6), sample, level, m)
                if m in CONTROL:
                    check(v == orig['methods'][m], sample, level, m)
                pairs = match['disjoint_pairs']
                check(v['correct'] + v['reverse'] + v['tie'] == pairs, sample, m)
                ok, err = v['both_correct_confident'], v['both_wrong_confident']
                check(ok <= v['correct'] and err <= v['reverse'] and
                      ok + err <= v['both_confident'] <= pairs, sample, m)
                if sample == 'held':
                    tp, bp, _ = row['scores'][m]['confident']
                    check(ok <= min(tp[0], bp[2]) and err <= min(tp[2], bp[0]),
                          level, m, 'confident pairs')
    for k in ('n','organizations'):
        check(out['small'][k] + out['large'][k] == out['held'][k], 'partition', k)
    for method in MODELS:
        a,b,c = (out[k]['scores'][method] for k in ('small','large','held'))
        for i in range(3):
            for j in range(3):
                check(a['confident'][i][j]+b['confident'][i][j]==c['confident'][i][j],
                      'partition counts',method,i,j)
        for k, w in (('brier3','n'), ('brier_tp','n'), ('org_brier3','organizations')):
            weighted = (a[k]*out['small'][w]+b[k]*out['large'][w])/out['held'][w]
            check(equal(weighted,c[k]), 'partition mean', method, k)
    print('Checked 6 cohorts, 8 methods, 7 contrasts and 3 pairing levels.')


if __name__ == '__main__':
    verify()
