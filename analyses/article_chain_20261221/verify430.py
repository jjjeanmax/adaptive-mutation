"""Verify the saved 430 aggregates. Never process individual alerts here."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify420 import check, equal, check_scores, LEVELS, counts

MODELS = ['full', 'presence', 'frequency', 'gap', 'last', 'unordered', 'ordered',
          'loss', 'delay', 'loss_ref', 'delay_ref']
DIFFS = {'ordered-frequency', 'ordered-unordered', 'ordered-last', 'ordered-gap',
         'gap-frequency', 'last-frequency', 'loss-loss_ref', 'delay-delay_ref',
         'loss-ordered', 'delay-ordered'}


def load(name):
    return json.loads((HERE/name).read_bytes())


def verify():
    old, proof = load('results420.json'), load('seal420.json')
    out, seal = load('results430.json'), load('seal430.json')
    check(out['classes'] == seal['classes'] == old['classes'], 'classes')
    check(out['methods'] == seal['methods'] == MODELS, 'methods')
    for key in ('keys', 'matched'):
        check(proof[key] == seal[key], key)
    for key in ('train', 'held', 'fitted', 'fillers', 'inputs'):
        check(proof['inputs'][key] == seal['inputs'][key], 'input', key)
    audit = seal['inputs']['audit']
    n = audit['has_history']
    check(n == out['held_history']['n'] == proof['inputs']['audit']['has_history'],
          'coverage')
    check(audit['user_latest'] + audit['detector_latest'] +
          audit['neither'] + audit['tied_both'] == n, 'directions')
    check(audit['both'] + audit['neither'] <= n and
          audit['tied_both'] + audit['same_bin_distinct'] <= audit['both'],
          'contacts')
    for sample in ('held', 'held_no_shared', 'clean_fit_clean_test', 'held_history'):
        row, ref = out[sample], old[sample]
        for k in ('n', 'grades', 'organizations'):
            check(row[k] == ref[k], sample, k)
        check(set(row['scores']) == set(MODELS), sample, 'methods')
        for method, stats in row['scores'].items():
            if sample == 'held':
                check_scores(stats, row['n'], row['grades'], (sample, method))
            if method in MODELS[:3]:
                for k, v in stats.items():
                    check(equal(v, ref['scores'][method][k]), sample, method, k)
        check(set(row['diffs']) == DIFFS, 'comparisons')
        for pair, d in row['diffs'].items():
            a, b = [row['scores'][m] for m in pair.split('-')]
            check(equal(d['mean'], a['org_brier3'] - b['org_brier3']), sample, pair)
            lo, hi = d['ci']
            check(-2 <= lo <= hi <= 2, sample, 'CI')
            check(d['meets'] == (hi < 0 and a['brier3'] <= b['brier3'] and
                                 a['ece_tp'] <= b['ece_tp']), sample, 'rule')
            check(sum(d['won_tied_lost']) == row['organizations'], sample, 'org count')
        for level in LEVELS:
            match, orig = row['matches'][level], ref['matches'][level]
            for k in ('counts', 'mixed', 'groups', 'disjoint_pairs'):
                check(match[k] == orig[k], sample, level, k)
            for m in MODELS:
                v = match['methods'][m]
                check(counts(v.values(), 6), sample, level, m)
                if m in MODELS[:3]:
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
    print('Checked 4 cohorts, 11 methods, 10 contrasts and 3 pairing levels.')


if __name__ == '__main__':
    verify()
