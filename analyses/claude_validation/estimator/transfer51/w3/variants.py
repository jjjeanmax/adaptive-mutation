"""Reviewer variants (Claude, W3 m51). NOT Codex code. Frozen model, no retraining.

Usage: python -I variants.py <LAB copy dir> <r04 root> <out.json>
Imports Codex functions from the personal copy only; does not modify them.
"""
import sys, json
from collections import Counter
from pathlib import Path

LAB = Path(sys.argv[1]); ROOT = Path(sys.argv[2]); OUT = Path(sys.argv[3])
sys.path.insert(0, str(LAB))
import numpy as np
from phase_replay.benign_transfer import rows
from phase_replay.http_only import frozen, windows, decisions
from phase_replay.replay import GRID, threadpool_limits
from phase_order import _project
from phase_observations import observe, SYMBOLS

PIN = 'feb21c4a2b38847622ee244a5d3de356c70d7c092f54e2a124c54359fe012efa'


def feats(data, c, wstart):
    """Same projection as http_only.windows for one cut c: history = events with
    round(c-.8,10) <= t < c; status observed iff some event in [wstart, c)."""
    hist = [e for e in data if round(c - .8, 10) <= e[0] < c]
    x = _project(hist, c, .020, .6, True)
    st = 'observed' if any(wstart <= e[0] < c for e in data) else 'empty_window'
    return x, st


def decide(model, frames):
    out = []
    for x, s in frames:
        d = model.score(x, s)
        p = np.asarray(d.probabilities)
        forced = int(p.argmax())
        checked = d.possible[0] if len(d.possible) == 1 else 6
        out.append(dict(forced=forced, checked=int(checked), pmax=float(p.max()),
                        reason=d.reason, p=[round(float(v), 6) for v in p]))
    return out


def hist(vals):
    c = Counter(vals)
    return [c[i] for i in range(7)]


def main():
    model = frozen(PIN)
    R = rows(ROOT)
    res = {}
    per = {}
    # --- O: Codex selection re-implemented, checked against windows() exactly
    mism = 0
    dropped_tail = 0  # episodes with events in (last grid point, end)
    dropped_events = 0
    for r in R:
        data = sorted(observe(e) for e in r['events'])
        ends = [t for t in GRID if t <= r['end']]
        ref = list(windows(r['events'], ends))
        mine = [feats(data, c, (c - .2) if i else 0.) for i, c in enumerate(ends)]
        if [(x, s) for x, s in ref] != mine:
            mism += 1
        k = sum(ends[-1] <= t < r['end'] for t, _ in data)
        dropped_tail += k > 0
        dropped_events += k
    res['check_reimplementation'] = dict(mismatching_episodes=mism, n=len(R))
    res['events_after_last_grid_point'] = dict(episodes=dropped_tail, n=len(R), events=dropped_events,
                                               total_events=sum(len(r['events']) for r in R))

    def run(name, frames_fn, note):
        last, allw, extra = [], [], Counter()
        rec = []
        for r in R:
            fr = frames_fn(r)
            if fr is None:
                extra['skipped'] += 1
                continue
            d = decide(model, fr)
            last.append(d[-1]); allw.extend(d)
            rec.append(dict(run=r['run'], series=r['series'], last=d[-1]['checked'], lastf=d[-1]['forced'],
                            last_p=d[-1]['p'], n_windows=len(d)))
        res[name] = dict(note=note,
            last=dict(n=len(last), forced=hist(x['forced'] for x in last), checked=hist(x['checked'] for x in last),
                      reasons=dict(Counter(x['reason'] for x in last)),
                      pmax_min=min(x['pmax'] for x in last) if last else None,
                      pmax_max=max(x['pmax'] for x in last) if last else None),
            all=dict(n=len(allw), forced=hist(x['forced'] for x in allw), checked=hist(x['checked'] for x in allw),
                     reasons=dict(Counter(x['reason'] for x in allw))),
            skipped=extra['skipped'])
        per[name] = rec

    def grid_o(r):
        return [t for t in GRID if t <= r['end']]

    # O: original selection
    def f_O(r):
        data = sorted(observe(e) for e in r['events'])
        ends = grid_o(r)
        return [feats(data, c, (c - .2) if i else 0.) for i, c in enumerate(ends)]
    run('O_original', f_O, 'Codex selection: GRID points <= end, windows [c-.2,c), first [0,.2)')

    # V1: grid shifted so that last window ends exactly at end
    def f_V1(r):
        data = sorted(observe(e) for e in r['events'])
        ends = grid_o(r); delta = r['end'] - ends[-1]
        ends = [c + delta for c in ends]
        return [feats(data, c, (c - .2) if i else 0.) for i, c in enumerate(ends)]
    run('V1_shift_to_cut', f_V1, 'reviewer variant: all cuts shifted by end-lastgrid; last window [end-.2,end); first window from 0')

    # V2: V1 with explicit filter received_s < end (by construction of rows() all events already satisfy it)
    nfilt = [0, 0]
    def f_V2(r):
        ev = [e for e in r['events'] if e['received_s'] < r['end']]
        nfilt[0] += len(r['events']) - len(ev); nfilt[1] += len(r['events'])
        data = sorted(observe(e) for e in ev)
        ends = grid_o(r); delta = r['end'] - ends[-1]
        ends = [c + delta for c in ends]
        return [feats(data, c, (c - .2) if i else 0.) for i, c in enumerate(ends)]
    run('V2_shift_to_cut_received_lt_cut', f_V2, 'reviewer variant: V1 with explicit received_s<end filter')
    res['V2_shift_to_cut_received_lt_cut']['removed_events'] = dict(removed=nfilt[0], total=nfilt[1])

    # V2b: original grid plus an extra partial last window [lastgrid, end)
    def f_V2b(r):
        data = sorted(observe(e) for e in r['events'])
        ends = grid_o(r)
        fr = [feats(data, c, (c - .2) if i else 0.) for i, c in enumerate(ends)]
        fr.append(feats(data, r['end'], ends[-1]))
        return fr
    run('V2b_grid_plus_partial_last', f_V2b, 'reviewer variant: original grid + extra last window [lastgrid,end) evaluated at end')

    # V3: drop the session-opening POST, original grid
    def f_V3(r):
        ev = r['events'][1:]
        assert r['events'][0]['method'] == 'POST'
        data = sorted(observe(e) for e in ev)
        ends = grid_o(r)
        return [feats(data, c, (c - .2) if i else 0.) for i, c in enumerate(ends)]
    run('V3_no_session_POST', f_V3, 'reviewer variant: original grid, first event (POST /session) removed')

    # V3b: drop POST and shift to cut
    def f_V3b(r):
        data = sorted(observe(e) for e in r['events'][1:])
        ends = grid_o(r); delta = r['end'] - ends[-1]
        ends = [c + delta for c in ends]
        return [feats(data, c, (c - .2) if i else 0.) for i, c in enumerate(ends)]
    run('V3b_no_POST_shift_to_cut', f_V3b, 'reviewer variant: V1 + POST removed')

    # V4: window before the last (original grid)
    def f_V4(r):
        fr = f_O(r)
        return fr[:-1]
    run('V4_penultimate', f_V4, 'reviewer variant: original grid, last reported window = the one before the last')

    # V4b: last cut, but the last two GETs removed from history
    def f_V4b(r):
        ev = r['events'][:-2]
        data = sorted(observe(e) for e in ev)
        ends = grid_o(r)
        return [feats(data, c, (c - .2) if i else 0.) for i, c in enumerate(ends)]
    run('V4b_last_two_GET_removed', f_V4b, 'reviewer variant: original grid, two last events (GETs) removed; status may become empty')

    # V5a: single last GET alone, cut at end, window [end-.2,end)
    def f_V5a(r):
        e = r['events'][-1]; assert e['method'] == 'GET' and e['status'] == 200
        data = [observe(e)]
        return [feats(data, r['end'], r['end'] - .2)]
    run('V5a_single_GET_at_end', f_V5a, 'reviewer variant: history = only the last GET (200, same size group), cut at end')

    # V5b: single last GET alone, cut at the original last grid point if it lies in the window
    def f_V5b(r):
        ends = grid_o(r)
        g = [e for e in r['events'] if ends[-1] - .2 <= e['received_s'] < ends[-1]]
        e = g[-1]
        return [feats([observe(e)], ends[-1], ends[-1] - .2)]
    run('V5b_single_GET_at_lastgrid', f_V5b, 'reviewer variant: history = only the later GET of the last original window, cut = last grid point')

    # V5c: POST + first (catalog) GET only, cut just after that GET + 100 ms
    def f_V5c(r):
        ev = r['events'][:2]
        data = sorted(observe(e) for e in ev)
        c = ev[1]['received_s'] + .1
        return [feats(data, c, c - .2)]
    run('V5c_POST_plus_one_GET', f_V5c, 'reviewer variant: history = POST + first GET, cut = GET time + 0.1 s')

    # V6: sweep of the cut every 10 ms from 0.2 s to end, full history (exploratory)
    def f_V6(r):
        data = sorted(observe(e) for e in r['events'])
        cs = []
        c = r['end']
        while c >= .2:
            cs.append(c); c -= .01
        cs.reverse()
        return [feats(data, c, c - .2) for c in cs]
    run('V6_sweep_10ms', f_V6, 'reviewer variant: cuts every 10 ms back from end to >=0.2 s; "last" = at end')

    # symbol summary
    sym = Counter()
    for r in R:
        sym[tuple(SYMBOLS[observe(e)[1]] for e in r['events'])] += 1
    res['symbol_sequences'] = {str(k): v for k, v in sym.items()}
    res['model'] = dict(threshold=model.threshold, temperature=model.temp)
    OUT.write_text(json.dumps(dict(results=res), indent=1), encoding='utf8')
    (OUT.parent / (OUT.stem + '_per_episode.json')).write_text(json.dumps(per), encoding='utf8')
    for k, v in res.items():
        if isinstance(v, dict) and 'last' in v:
            print(k, 'last n', v['last']['n'], 'forced', v['last']['forced'], 'checked', v['last']['checked'],
                  'pmax', round(v['last']['pmax_min'], 4), round(v['last']['pmax_max'], 4),
                  '| all n', v['all']['n'], 'forced', v['all']['forced'], 'checked', v['all']['checked'])
        else:
            print(k, v)


with threadpool_limits(limits=1):
    main()
