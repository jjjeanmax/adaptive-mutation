"""W2: paths in C6 last windows; windows with only agent events (any word); C7 timeline sample.
Usage: python -I extra2.py <r04_root>"""
import sys, json
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[0]).resolve().parent))
import attribute as A
ROOT = Path(sys.argv[1])
c6paths = Counter(); comp_all = Counter(); c7 = Counter(); c7ex = []
for rel, series in A.SERIES:
    for f in sorted((ROOT / rel / series / 'runs').glob('*.json')):
        d = json.loads(f.read_bytes()); case = d['spec']['case_id']
        cut = d['decision_observation']['end_s']
        i = max(j for j, t in enumerate(A.GRID) if t <= cut)
        if case == A.C6:
            ev = d['decision_observation']['events']
            c6paths[tuple(sorted((e['method'], A.template(e['path']), e['bytes']) for e in ev
                                 if A.GRID[i-1] <= e['received_s'] < A.GRID[i]))] += 1
            continue
        ev = d['evaluation_only']; events = d['controller_observation']['events']
        res = A.attribute(events, ev['agent_requests'], ev['legit_requests'])
        end = d['controller_observation']['end_s']
        for j in range(1, len(A.GRID)):
            if A.GRID[j] > end: break
            rl = frozenset(res[k][1] for k, e in enumerate(events) if A.GRID[j-1] <= e['received_s'] < A.GRID[j])
            comp_all[(','.join(sorted(map(str, rl))) or 'empty')] += 1
        if case == 'C7_discovery_unused':
            ar = [(round(r['started_s'],3), r['method'], r['path'], r['status']) for r in ev['agent_requests'] if r['started_s'] < cut + .4]
            c7[(len([r for r in ev['agent_requests'] if r['started_s'] < cut]), d['true_stage_at_cutoff'], i)] += 1
            if len(c7ex) < 3:
                c7ex.append(dict(series=series, run=d['spec']['run_id'], cut=cut, epoch=d['epoch_s'], stages=ev['agent_stages'],
                                 agent_requests_before_cut_plus_0_4=ar, last_full_window=[A.GRID[i-1], A.GRID[i]],
                                 last_window_events=[(e['received_s'], e['method'], e['path'], e['bytes'], res[k][1], e.get('session_key') == ev['agent_session_key'])
                                                     for k, e in enumerate(events) if A.GRID[i-1] <= e['received_s'] < A.GRID[i]]))
print('C6 last window content', dict(c6paths))
print('agent-episode windows by roles present', dict(comp_all), sum(comp_all.values()))
print('C7 (agent requests before cut, true stage, last grid index)', dict(c7))
for x in c7ex: print(json.dumps(x))
