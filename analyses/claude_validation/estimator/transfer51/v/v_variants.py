"""VARIANTS OF REVIEWER V (m51) -- not Codex results.
Own loader (stdlib) of C6 episodes; only Codex functions windows/decisions/frozen are imported from the personal copy
V/codex_06c4f705 to run the frozen model (PIN checked by frozen()). Codex code is not modified.

Usage: python -I v_variants.py <codex lab dir> <r04 root> <out.json>
"""
import json, sys, math
from collections import Counter, defaultdict
from pathlib import Path

LAB = Path(sys.argv[1]); ROOT = Path(sys.argv[2]); OUT = Path(sys.argv[3])
sys.path.insert(0, str(LAB))
from phase_replay.http_only import frozen, windows, decisions  # noqa
from phase_replay.replay import threadpool_limits  # noqa
PIN = 'feb21c4a2b38847622ee244a5d3de356c70d7c092f54e2a124c54359fe012efa'
G = [i * .2 for i in range(1, 121)]
F = ('source', 'occurred_s', 'received_s', 'method', 'status', 'bytes')


def load():
    for ci in sorted(ROOT.iterdir()):
        for att in sorted(ci.iterdir()):
            for ser in sorted(att.iterdir()):
                if not (ser.is_dir() and ser.name.startswith('main_')):
                    continue
                plan = json.loads((ser / 'plan.json').read_text())
                n = json.loads((ser / 'collection_complete.json').read_text())['episodes']
                for spec in plan[:n]:
                    if spec['case_id'] != 'C6_benign_only':
                        continue
                    d = json.loads((ser / 'runs' / (spec['run_id'] + '.json')).read_text())
                    ob = d['decision_observation']
                    ev = sorted(({k: e[k] for k in F} for e in ob['events']), key=lambda e: e['received_s'])
                    yield dict(series=ser.name, block=spec['block'], end=ob['end_s'], epoch=d['epoch_s'], ev=ev)


def shifted(ev, shift, drop_neg=True):
    out = []
    for e in ev:
        t = dict(e)
        t['received_s'] = e['received_s'] + shift
        t['occurred_s'] = e['occurred_s'] + shift
        if t['occurred_s'] < 0 or t['received_s'] < 0:
            if drop_neg:
                continue
        out.append(t)
    return out


def run(model, ev, end):
    ends = [g for g in G if g <= end + 1e-12]
    if not ends:
        return None
    frame = list(windows(ev, ends))
    p = decisions(model, frame)
    return int(p['checked'][0][-1]), int(p['forced'][0][-1]), frame[-1][1], len(ends)


def aligned(ev, c):
    """window ending exactly at cut c: shift clock forward by 0.2m - c, keep all events < c."""
    m = int(math.floor(c / .2 + 1e-9)) + 1
    shift = G[m - 1] - c
    e2 = shifted([e for e in ev if e['received_s'] < c], shift)
    return e2, G[m - 1]


def main():
    model = frozen(PIN)
    res = defaultdict(Counter)
    for r in load():
        ev, end, k3 = r['ev'], r['end'], sum(g <= r['end'] for g in G)
        key = f"{r['series']}|nodes{k3}"
        # V0: Codex alignment (own driver)
        c, f, st, n = run(model, ev, end)
        res['V0_checked'][c] += 1; res['V0_forced'][f] += 1
        res['V0_checked_by_series_nodes'][f'{key}|{c}'] += 1
        # V1b: window ends at the cut, all events kept (clock shifted forward)
        e2, c2 = aligned(ev, end)
        c, f, st, n = run(model, e2, c2)
        res['V1b_checked'][c] += 1; res['V1b_forced'][f] += 1
        # V1: grid anchored at the cut going backwards; events before first node dropped
        s = end - .2 * math.floor(end / .2)
        e3 = shifted(ev, -s)
        c, f, st, n = run(model, e3, end - s)
        res['V1_checked'][c] += 1
        # V3: Codex alignment, POST /session removed
        c, f, st, n = run(model, ev[1:], end)
        res['V3_checked'][c] += 1
        # V2: origin at client epoch, earlier events (POST /session) dropped
        e4 = shifted(ev, -r['epoch'])
        c, f, st, n = run(model, e4, end - r['epoch'])
        res['V2_checked'][c] += 1
        # V6: sweep of cuts end, end-0.01, ... >= 0.2, window ends at the cut
        j = 0
        while end - .01 * j >= .2:
            cc = end - .01 * j
            e5, c5 = aligned(ev, cc)
            nget = sum(1 for e in ev if e['received_s'] < cc and e['method'] == 'GET')
            c, f, st, n = run(model, e5, c5)
            res['V6_checked_by_nget'][f'{min(nget, 2)}|{c}'] += 1
            j += 1
    out = {k: {str(a): b for a, b in sorted(v.items(), key=str)} for k, v in res.items()}
    OUT.write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


with threadpool_limits(limits=1):
    main()
