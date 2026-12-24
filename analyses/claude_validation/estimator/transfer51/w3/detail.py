"""Reviewer diagnostics (Claude W3): sweep breakdown by number of GETs before the cut; threshold margins."""
import sys, json
from collections import Counter, defaultdict
from pathlib import Path
LAB = Path(sys.argv[1]); ROOT = Path(sys.argv[2]); OUT = Path(sys.argv[3])
sys.path.insert(0, str(LAB))
import numpy as np
from phase_replay.benign_transfer import rows
from phase_replay.http_only import frozen
from phase_replay.replay import GRID, threadpool_limits
from phase_order import _project
from phase_observations import observe
PIN = 'feb21c4a2b38847622ee244a5d3de356c70d7c092f54e2a124c54359fe012efa'

def score(model, data, c, w0):
    h = [e for e in data if round(c-.8, 10) <= e[0] < c]
    st = 'observed' if any(w0 <= e[0] < c for e in data) else 'empty_window'
    d = model.score(_project(h, c, .020, .6, True), st)
    p = np.asarray(d.probabilities)
    return int(p.argmax()), (d.possible[0] if len(d.possible) == 1 else 6), float(p.max()), d.reason

with threadpool_limits(limits=1):
    model = frozen(PIN); R = rows(ROOT)
    out = {}
    # sweep by (POST present, #GET before cut, #events in window)
    tab = defaultdict(lambda: [0]*7); tabf = defaultdict(lambda: [0]*7)
    q0cases = []
    for r in R:
        data = sorted(observe(e) for e in r['events'])
        c = r['end']
        while c >= .2:
            nget = sum(1 for e, ev in zip(data, r['events']) if e[0] < c and ev['method'] == 'GET')
            nwin = sum(1 for e in data if c-.2 <= e[0] < c)
            f, k, pm, why = score(model, data, c, c-.2)
            key = f'GET_before_cut={nget},events_in_window={nwin}'
            tab[key][k] += 1; tabf[key][f] += 1
            if k == 0:
                q0cases.append(dict(run=r['run'], cut=round(c, 4), nget=nget, nwin=nwin,
                                    age_last=round(c - max(e[0] for e in data if e[0] < c), 4), pmax=round(pm, 4)))
            c -= .01
    out['sweep_checked_by_key'] = dict(sorted(tab.items()))
    out['sweep_forced_by_key'] = dict(sorted(tabf.items()))
    out['sweep_q0_cases'] = q0cases
    # threshold margins in the original selection
    marg = []; top2 = []
    for r in R:
        data = sorted(observe(e) for e in r['events'])
        ends = [t for t in GRID if t <= r['end']]
        for i, c in enumerate(ends):
            h = [e for e in data if round(c-.8, 10) <= e[0] < c]
            st = 'observed' if any(((c-.2) if i else 0.) <= e[0] < c for e in data) else 'empty_window'
            d = model.score(_project(h, c, .020, .6, True), st)
            p = np.sort(np.asarray(d.probabilities))
            top2.append(p[-1]-p[-2])
            if st == 'observed':
                marg.append(abs(p[-1]-model.threshold))
    out['O_min_abs_pmax_minus_threshold_observed'] = float(min(marg))
    out['O_n_observed_within_1e-6_of_threshold'] = int(sum(m < 1e-6 for m in marg))
    out['O_n_observed_within_1e-3_of_threshold'] = int(sum(m < 1e-3 for m in marg))
    out['O_n_observed'] = len(marg)
    out['O_min_top2_gap_all'] = float(min(top2)); out['O_n_all'] = len(top2)
    # V5a by age of single GET
    ages = defaultdict(lambda: [0]*7)
    for r in R:
        e = r['events'][-1]; t, j = observe(e)
        age = r['end'] - t
        f, k, pm, why = score(model, [(t, j)], r['end'], r['end']-.2)
        ages[f'age_{int(age*100)/100:.2f}'][k] += 1
    out['V5a_checked_by_age_10ms'] = dict(sorted(ages.items()))
    OUT.write_text(json.dumps(out, indent=1), encoding='utf8')
    for k, v in out.items():
        if k != 'sweep_q0_cases': print(k, v)
    print('q0 cases', len(q0cases), q0cases[:10])
    print(Counter((q['nget'], q['nwin']) for q in q0cases))
