"""Пересчёт чисел REPORT81 из сохранённых итогов. Только чтение JSON, без numpy."""
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
R = json.loads((root / 'experiments/article2-attack-state-lab-v02/phase_replay/result.json').read_bytes())
S = json.loads((root / 'analyses/article_chain_20261221/phase_size81.json').read_bytes())
P = ('nominal', 'higher_legit', 'slower_agent')
out = {}


def m(p, meth, part='all'):
    return R[p]['methods'][meth][part]


def trace(cm):
    return sum(cm[i][i] for i in range(6))


for p in P:
    row = {}
    for meth in R[p]['methods']:
        a = m(p, meth)
        t = m(p, meth, 'transition')
        st = m(p, meth, 'stable')
        cm = a['confusion']
        row[meth] = dict(n=a['n'], cm_sum=sum(map(sum, cm)), correct=a['correct'], trace=trace(cm),
                         excluded=a['excluded'], ambiguous=a['ambiguous'],
                         macro_f1=round(a['macro_f1'], 6), brier=round(a['brier'], 6), ece=round(a['ece'], 6),
                         log_loss=round(a['log_loss'], 6),
                         S0=R[p]['methods'][meth]['S0'], tr_n=t['n'], tr_correct=t['correct'],
                         st_n=st['n'], st_correct=st['correct'],
                         phases={q: (v['n'], v['correct'], v['excluded'], v['ambiguous'], v['could_pass'])
                                 for q, v in a['phases'].items()})
    # per-run comparisons shares vs P1_argmax
    runs = R[p]['per_run']
    d = [r['shares'][0] - r['P1_argmax'][0] for r in runs]
    row['per_run_shares_vs_P1argmax'] = dict(n=len(runs), better=sum(x > 0 for x in d), same=sum(x == 0 for x in d),
                                             worse=sum(x < 0 for x in d), total=sum(d))
    fam = {}
    for r in runs:
        f, mode = r['run_id'].rsplit('-', 1)
        fam.setdefault(f, {})[mode] = r['shares'][0] - r['P1_argmax'][0]
    s = [sum(v.values()) for v in fam.values()]
    row['families'] = dict(n=len(fam), better=sum(x > 0 for x in s), same=sum(x == 0 for x in s), worse=sum(x < 0 for x in s))
    row['reasons'] = R[p]['reasons']
    row['runs'] = R[p]['runs']
    row['s0_runs'] = sum('-S0-' in r['run_id'] for r in runs)
    out[p] = row

tot = {}
for meth in R['nominal']['methods']:
    tot[meth] = dict(
        correct=sum(out[p][meth]['correct'] for p in P),
        excluded=sum(out[p][meth]['excluded'] for p in P),
        ambiguous=sum(out[p][meth]['ambiguous'] for p in P),
        n=sum(out[p][meth]['n'] for p in P),
        tr_correct=sum(out[p][meth]['tr_correct'] for p in P),
        tr_n=sum(out[p][meth]['tr_n'] for p in P),
        S0_false=sum(out[p][meth]['S0']['false_active'] for p in P),
        S0_amb=sum(out[p][meth]['S0']['ambiguous'] for p in P),
    )
out['totals'] = tot
phase = {}
for q in ('q0', 'q1', 'q2', 'q3', 'q4', 'q5'):
    n = sum(m(p, 'shares')['phases'][q]['n'] for p in P)
    n2 = sum(m(p, 'P1_argmax')['phases'][q]['n'] for p in P)
    a = sum(m(p, 'P1_argmax')['phases'][q]['correct'] for p in P)
    b = sum(m(p, 'shares')['phases'][q]['correct'] for p in P)
    ex = sum(m(p, 'shares')['phases'][q]['excluded'] for p in P)
    amb = sum(m(p, 'shares')['phases'][q]['ambiguous'] for p in P)
    phase[q] = dict(n=n, n_check=n2, P1_argmax=a, shares=b, delta=b - a, excluded_shares=ex, amb=amb,
                    excl_share_pct=round(100 * ex / n, 3), shares_correct_pct=round(100 * b / n, 3))
out['phase_table'] = phase
out['phase_totals'] = {k: sum(v[k] for v in phase.values()) for k in ('n', 'P1_argmax', 'shares', 'delta', 'excluded_shares')}
# r05 test
out['r05'] = dict(runs=R['r05']['runs'], n=R['r05']['methods']['shares']['all']['n'], sizes=R['sizes'],
                  temperature=R['temperature'], radius=R['radius'])
# size table
size = {}
for p in P:
    sm = S[p]
    q5 = sm['all']['phases']['q5']
    q5b = m(p, 'shares')['phases']['q5']
    size[p] = dict(without_correct=sm['all']['correct'], with_correct=m(p, 'shares')['correct'],
                   s0_without=sm['s0_false_active'], s0_with=R[p]['methods']['shares']['S0']['false_active'],
                   q5_with=(q5b['correct'], q5b['n']), q5_without=(q5['correct'], q5['n']),
                   delta_by_phase=sm['delta_by_phase'], delta_sum=sum(sm['delta_by_phase'].values()),
                   macro_f1_without=round(sm['all']['macro_f1'], 6), tr_without=sm['transition']['correct'],
                   cm_sum=sum(map(sum, sm['all']['confusion'])))
out['size'] = size
out['size_totals'] = dict(drop=sum(size[p]['with_correct'] - size[p]['without_correct'] for p in P),
                          q5_gain=sum(size[p]['q5_without'][0] - size[p]['q5_with'][0] for p in P))
print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
