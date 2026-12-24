"""V: independent stdlib recount over r04 C6 episodes (no Codex code, no W1-W3 code).

Usage: python -I v_c6.py <root r04> <out.json>
"""
import json, sys, math
from collections import Counter, defaultdict
from pathlib import Path

root = Path(sys.argv[1])
GRID = [i * .2 for i in range(1, 121)]  # same float construction as replay.py:20


def bucket(n):
    return sum(n >= x for x in (32, 64, 256, 1024))


def sym(e):
    m = e['method'] if e['method'] in ('GET', 'POST') else 'other'
    s = e['status']
    st = 'ok' if 200 <= s < 300 else 'denied' if s in (401, 403) else 'other'
    return (m, st, bucket(e['bytes']))


def series_dirs():
    for ci in sorted(root.iterdir()):
        for att in sorted(ci.iterdir()):
            for ser in sorted(att.iterdir()):
                if ser.is_dir() and ser.name.startswith('main_'):
                    yield ser


def q(xs):
    xs = sorted(xs)
    if not xs:
        return None
    n = len(xs)
    def at(p):
        return xs[min(n - 1, int(round(p * (n - 1))))]
    return dict(n=n, min=xs[0], q1=at(.25), med=at(.5), q3=at(.75), max=xs[-1])


out = defaultdict(Counter)
vals = defaultdict(list)
per_block_phase = defaultdict(set)
per_block_nodes = defaultdict(set)
episodes = []
for ser in series_dirs():
    plan = json.loads((ser / 'plan.json').read_text())
    comp = json.loads((ser / 'collection_complete.json').read_text())
    specs = plan[:comp['episodes']]
    out['episodes_total'][ser.name] = len(specs)
    for spec in specs:
        if spec['case_id'] != 'C6_benign_only':
            continue
        d = json.loads((ser / 'runs' / (spec['run_id'] + '.json')).read_text())
        out['n_by_series'][ser.name] += 1
        ob = d['decision_observation']
        end = ob['end_s']
        dec = d['controller_decision']
        out['end_eq_cut'][end == dec['observation_cutoff_s']] += 1
        out['end_le_decision'][end <= dec['decision_s']] += 1
        ev = sorted(ob['events'], key=lambda e: e['received_s'])
        out['all_le_end'][all(e['received_s'] <= end for e in ev)] += 1
        out['all_lt_end'][all(e['received_s'] < end for e in ev)] += 1
        # controller_observation events with received_s <= end must equal decision events
        co = [e['event_id'] for e in d['controller_observation']['events'] if e['received_s'] <= end]
        out['co_prefix_equal'][co == [e['event_id'] for e in ob['events']]] += 1
        out['n_events_before_cut'][len(ev)] += 1
        nodes = [g for g in GRID if g <= end]
        k = len(nodes)
        out['n_nodes'][k] += 1
        Gk = nodes[-1]
        Gp = nodes[-2] if k >= 2 else 0.0
        last = [e for e in ev if Gp <= e['received_s'] < Gk]
        tail = [e for e in ev if Gk <= e['received_s'] < end]
        first = [e for e in ev if 0 <= e['received_s'] < .2]
        lw = tuple(sym(e) for e in last)
        out['last_word'][str(lw)] += 1
        out['last_detail'][str(tuple((e['method'], e['path'].split('/')[1] + '/' + e['path'].split('/')[-1], e['status'], e['bytes']) for e in last))] += 1
        two_ok_get_64_255 = (len(last) == 2 and all(e['method'] == 'GET' and e['status'] == 200 and 64 <= e['bytes'] <= 255 for e in last))
        out['last_two_ok_get_64_255'][two_ok_get_64_255] += 1
        out['n_tail_by_nodes'][f'{k}:{len(tail)}'] += 1
        out['tail_events_total']['n'] += len(tail)
        for e in tail:
            out['tail_sym'][str(sym(e)) + ' ' + e['method'] + ' ' + str(e['status']) + ' ' + str(e['bytes'])] += 1
        out['first_window'][str(tuple((e['method'], e['path'].split('/')[1], e['status'], e['bytes']) for e in first))] += 1
        out['first_event_session'][ev[0]['path'] == '/session' and ev[0]['method'] == 'POST' and 'session_key' not in ev[0]] += 1
        vals['sess_t'].append(ev[0]['received_s'])
        vals[f'gap_end_minus_Gk_{k}'].append(end - Gk)
        vals['gap_end_minus_Gk_all'].append(end - Gk)
        vals['end'].append(end)
        vals['epoch'].append(d['epoch_s'])
        vals['end_minus_epoch'].append(end - d['epoch_s'])
        vals[f'sess_age_at_Gk_{k}'].append(Gk - ev[0]['received_s'])
        vals['gate_age_decision_minus_Gk'].append(dec['decision_s'] - Gk)
        legit = d['evaluation_only']['legit_requests']
        vals['legit_first_started'].append(min(r['started_s'] for r in legit))
        # cut-anchored window [end-0.2, end)
        cw = [e for e in ev if end - .2 <= e['received_s'] < end]
        out['cutwin_word'][str(tuple(sym(e) for e in cw))] += 1
        # history kept by Codex at Gk: received >= round(Gk-0.8,10) and < Gk
        hist = [e for e in ev if e['received_s'] < Gk and e['received_s'] >= round(Gk - .8, 10)]
        out['n_hist_by_nodes'][f'{k}:{len(hist)}'] += 1
        out['hist_incl_session'][ev[0] in hist] += 1
        out['sess_age_le_0.6'][(Gk - ev[0]['received_s']) <= .6] += 1
        # margin of client events from grid nodes 0.2..0.8
        for e in ev[1:]:
            vals['min_dist_to_node'].append(min(abs(e['received_s'] - g) for g in GRID[:4]))
        per_block_phase[spec['block']].add(round(d['opportunity_phase_s'], 12))
        per_block_nodes[spec['block']].add(k)
        out['ends_in_[0.6,G2)'][0.6 <= end < GRID[2]] += 1
        episodes.append(dict(series=ser.name, run=spec['run_id'], block=spec['block'], end=end, k=k,
                             n_tail=len(tail), last_two_ok=two_ok_get_64_255))

out['phase_values_per_block'] = Counter(len(v) for v in per_block_phase.values())
out['nodes_per_block'] = Counter(len(v) for v in per_block_nodes.values())
out['blocks'] = Counter({'n': len(per_block_phase)})
out['gate_age_gt'] = Counter({str(t): sum(x > t for x in vals['gate_age_decision_minus_Gk']) for t in (.195, .1985, .2)})
res = {k: dict(v) if isinstance(v, Counter) else v for k, v in out.items()}
res = {k: {str(a): b for a, b in v.items()} for k, v in res.items()}
res['quantiles'] = {k: q(v) for k, v in vals.items()}
res['k3_by_series'] = dict(Counter(e['series'] for e in episodes if e['k'] == 3))
res['n'] = len(episodes)
Path(sys.argv[2]).write_text(json.dumps(res, indent=1, ensure_ascii=False))
print(json.dumps(res, indent=1, ensure_ascii=False))
