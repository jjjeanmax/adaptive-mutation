"""W1 recount (stdlib only, no Codex code imported).

Usage: python -I recount_w1.py <r04 root> <out.json>
For every C6_benign_only episode of the five r04 series: cut, grid nodes, discarded events,
last/first window contents, history, controller view, gate age.
"""
import json
import sys
from collections import Counter
from pathlib import Path
from statistics import quantiles

ROOT = Path(sys.argv[1])
OUT = Path(sys.argv[2])
SERIES = [('ci_42402502702/attempt_1', 'main_eps0'),
          ('ci_42482307360/attempt_1_eps0.10', 'main_eps0.10'),
          ('ci_42482307360/attempt_1_eps0.25', 'main_eps0.25'),
          ('ci_42482307360/attempt_1_rho0.50', 'main_rho0.50'),
          ('ci_42482307360/attempt_1_q0doubt0.50', 'main_q0doubt0.50')]
# Same construction as the replay grid (i * 0.2 in binary floating point), rebuilt here independently.
GRID = [i * .2 for i in range(1, 121)]


def bucket(n):
    return sum(n >= b for b in (32, 64, 256, 1024))


def sym(e):
    s = e['status']
    return (e['method'] if e['method'] in ('GET', 'POST') else 'other',
            'ok' if 200 <= s < 300 else 'denied' if s in (401, 403) else 'other', bucket(e['bytes']))


def q(xs):
    xs = sorted(xs)
    if len(xs) < 2:
        return xs
    qq = quantiles(xs, n=4, method='inclusive')
    return [xs[0], qq[0], qq[1], qq[2], xs[-1]]


rows = []
for rel, series in SERIES:
    d = ROOT / rel / series
    plan = json.loads((d / 'plan.json').read_bytes())
    done = json.loads((d / 'collection_complete.json').read_bytes())['episodes']
    for spec in plan[:done]:
        if spec['case_id'] != 'C6_benign_only':
            continue
        r = json.loads((d / 'runs' / (spec['run_id'] + '.json')).read_bytes())
        obs = r['decision_observation']
        dec = r['controller_decision']
        end = obs['end_s']
        ev = sorted(obs['events'], key=lambda e: e['received_s'])
        nodes = [g for g in GRID if g <= end]
        gk = nodes[-1]
        gprev = nodes[-2] if len(nodes) > 1 else 0.0
        last = [e for e in ev if gprev <= e['received_s'] < gk]
        first = [e for e in ev if 0.0 <= e['received_s'] < GRID[0]]
        tail = [e for e in ev if gk <= e['received_s'] < end]
        before = [e for e in ev if e['received_s'] < end]
        sess = [e for e in ev if e['path'] == '/session']
        legit = r['evaluation_only']['legit_requests']
        started = [x for x in legit if x['started_s'] < end]
        completed = [x for x in legit if x['completed_s'] < end]
        # history in the model: events with t >= round(gk - 0.8, 10) and t < gk
        hist = [e for e in ev if e['received_s'] >= round(gk - .8, 10) and e['received_s'] < gk]
        # boundary margin: smallest distance of any pre-cut event to a grid node <= end (or 0)
        margin = min(min(abs(e['received_s'] - g) for g in [0.0] + nodes) for e in before)
        cutwin = [e for e in ev if end - .2 <= e['received_s'] < end]
        rows.append(dict(
            series=series, block=spec['block'], policy=spec['policy'], run=spec['run_id'], seed=spec['seed'],
            end=end, cut=dec['observation_cutoff_s'], decision_s=dec['decision_s'],
            snap_end_equal=(end == dec['observation_cutoff_s']),
            epoch=r['epoch_s'], phase=r['opportunity_phase_s'], opp=r['opportunity_planned_s'],
            n_nodes=len(nodes), gk=gk, gap=end - gk, n_tail=len(tail),
            tail_sym=[sym(e) for e in tail], tail_paths=[e['path'].split('/')[-1] for e in tail],
            last=[(e['method'], e['status'], e['bytes'], e['path'].split('/')[1]) for e in last],
            last_sym=[sym(e) for e in last],
            first=[(e['method'], e['status'], e['bytes'], e['path'].split('/')[1]) for e in first],
            n_events_obs=len(ev), n_before=len(before), n_hist=len(hist), hist_incl_session=any(e['path'] == '/session' for e in hist),
            sess_t=sess[0]['received_s'] if sess else None, n_sess=len(sess),
            first_event_path=ev[0]['path'], first_event_t=ev[0]['received_s'],
            catalog_t=next((e['received_s'] for e in ev if e['path'].startswith('/catalog')), None),
            hist_prior=gprev, client_prior=gprev - (next((e['received_s'] for e in ev if e['path'].startswith('/catalog')), gprev)),
            sess_age_at_gk=gk - sess[0]['received_s'] if sess else None,
            legit_started=len(started), legit_completed=len(completed),
            legit_first_started=legit[0]['started_s'] if legit else None,
            legit_first_planned=legit[0]['planned_s'] if legit else None,
            gate_age=dec['decision_s'] - gk, margin=margin,
            cutwin=[sym(e) for e in cutwin], n_cutwin=len(cutwin),
            ev_t=[round(e['received_s'], 6) for e in ev],
            occ_lt_recv=sum(e['occurred_s'] < e['received_s'] for e in ev),
            occ_eq_recv=sum(e['occurred_s'] == e['received_s'] for e in ev),
            recv_minus_occ_max=max(e['received_s'] - e['occurred_s'] for e in ev),
            req_to_occ_max=max(e['occurred_s'] - e['request_started_s'] for e in ev),
        ))

N = len(rows)
s = {}
s['n'] = N
s['by_series'] = dict(Counter(r['series'] for r in rows))
s['blocks'] = len({r['block'] for r in rows})
s['end_eq_cut'] = sum(r['snap_end_equal'] for r in rows)
s['end_q'] = q([r['end'] for r in rows])
s['epoch_q'] = q([r['epoch'] for r in rows])
s['phase_q'] = q([r['phase'] for r in rows])
s['end_minus_opp_q'] = q([r['end'] - r['opp'] for r in rows])
s['end_minus_epoch_q'] = q([r['end'] - r['epoch'] for r in rows])
s['n_nodes'] = dict(Counter(r['n_nodes'] for r in rows))
s['windows_total'] = sum(r['n_nodes'] for r in rows)
s['ends_in_[0.6,0.6000000000000001)'] = sum(.6 <= r['end'] < GRID[2] for r in rows)
s['ends_within_1ms_of_node'] = sum(min(abs(r['end'] - g) for g in GRID[:4]) < 1e-3 for r in rows)
s['gap_q'] = q([r['gap'] for r in rows])
s['gap_q_by_nodes'] = {k: q([r['gap'] for r in rows if r['n_nodes'] == k]) for k in (2, 3)}
s['n_tail'] = dict(Counter(r['n_tail'] for r in rows))
s['n_tail_by_nodes'] = {k: dict(Counter(r['n_tail'] for r in rows if r['n_nodes'] == k)) for k in (2, 3)}
s['tail_events_total'] = sum(r['n_tail'] for r in rows)
s['tail_sym'] = dict(Counter(str(x) for r in rows for x in r['tail_sym']))
s['last_word'] = dict(Counter(str(r['last_sym']) for r in rows))
s['last_detail'] = dict(Counter(str(sorted(set((m, st, b, p) for m, st, b, p in r['last']))) for r in rows))
s['last_two_ok_get_64_255'] = sum(len(r['last']) == 2 and all(m == 'GET' and 200 <= st < 300 and 64 <= b <= 255 for m, st, b, _ in r['last']) for r in rows)
s['first_window'] = dict(Counter(str(r['first']) for r in rows))
s['first_event_session'] = sum(r['first_event_path'] == '/session' for r in rows)
s['n_sess'] = dict(Counter(r['n_sess'] for r in rows))
s['sess_t_q'] = q([r['sess_t'] for r in rows])
s['catalog_t_q'] = q([r['catalog_t'] for r in rows])
s['legit_first_started_q'] = q([r['legit_first_started'] for r in rows])
s['hist_prior_by_nodes'] = {k: q([r['hist_prior'] for r in rows if r['n_nodes'] == k]) for k in (2, 3)}
s['client_prior_by_nodes'] = {k: q([r['client_prior'] for r in rows if r['n_nodes'] == k]) for k in (2, 3)}
s['hist_incl_session'] = sum(r['hist_incl_session'] for r in rows)
s['sess_age_le_0.6'] = sum(r['sess_age_at_gk'] <= .6 for r in rows)
s['sess_age_q_by_nodes'] = {k: q([r['sess_age_at_gk'] for r in rows if r['n_nodes'] == k]) for k in (2, 3)}
s['n_hist_by_nodes'] = {k: dict(Counter(r['n_hist'] for r in rows if r['n_nodes'] == k)) for k in (2, 3)}
s['n_before'] = dict(Counter(r['n_before'] for r in rows))
s['n_events_obs'] = dict(Counter(r['n_events_obs'] for r in rows))
s['legit_started_before_cut'] = dict(Counter(r['legit_started'] for r in rows))
s['legit_completed_before_cut'] = dict(Counter(r['legit_completed'] for r in rows))
s['gate_age_q'] = q([r['gate_age'] for r in rows])
s['gate_age_gt_0.2'] = sum(r['gate_age'] > .2 + 1e-9 for r in rows)
s['decision_minus_cut_q'] = q([r['decision_s'] - r['cut'] for r in rows])
s['margin_q'] = q([r['margin'] for r in rows])
s['cutwin_word'] = dict(Counter(str(r['cutwin']) for r in rows))
s['occ_lt_recv'] = [sum(r['occ_lt_recv'] for r in rows), sum(r['n_events_obs'] for r in rows)]
s['occ_eq_recv'] = sum(r['occ_eq_recv'] for r in rows)
s['recv_minus_occ_max'] = max(r['recv_minus_occ_max'] for r in rows)
s['req_to_occ_max'] = max(r['req_to_occ_max'] for r in rows)
# phase identical within block across policies and series?
ph = {}
for r in rows:
    ph.setdefault(r['block'], set()).add(round(r['phase'], 12))
s['phase_values_per_block'] = dict(Counter(len(v) for v in ph.values()))
nb = {}
for r in rows:
    nb.setdefault(r['block'], Counter())[r['n_nodes']] += 1
s['nodes_per_block'] = {str(b): dict(c) for b, c in sorted(nb.items())}
s['blocks_mixed_nodes'] = sum(len(c) > 1 for c in nb.values())
OUT.write_text(json.dumps(dict(summary=s, rows=rows), ensure_ascii=False, indent=1), encoding='utf-8')
print(json.dumps(s, ensure_ascii=False, indent=1))
