"""V: per-series timing of 2-node C6 episodes (stdlib)."""
import json, sys, statistics as S
from pathlib import Path
from collections import defaultdict
root = Path(sys.argv[1]); G = [i*.2 for i in range(1, 121)]
agg = defaultdict(lambda: defaultdict(list))
for ser in sorted(p for p in root.glob('ci_*/attempt_*/main_*') if p.is_dir()):
    plan = json.loads((ser/'plan.json').read_text()); n = json.loads((ser/'collection_complete.json').read_text())['episodes']
    for spec in plan[:n]:
        if spec['case_id'] != 'C6_benign_only': continue
        d = json.loads((ser/'runs'/(spec['run_id']+'.json')).read_text()); ob = d['decision_observation']
        ev = sorted(ob['events'], key=lambda e: e['received_s']); nodes = [g for g in G if g <= ob['end_s']]
        if len(nodes) != 2: continue
        Gk = nodes[-1]; last = [e for e in ev if nodes[-2] <= e['received_s'] < Gk]
        a = agg[ser.name]
        a['age_last_get'].append(Gk - last[-1]['received_s']); a['age_first_get_lastwin'].append(Gk - last[0]['received_s'])
        a['age_session'].append(Gk - ev[0]['received_s']); a['age_catalog'].append(Gk - ev[1]['received_s'])
        a['gap_two_gets'].append(last[1]['received_s'] - last[0]['received_s'])
for s, a in agg.items():
    print(s, len(a['age_session']), {k: (round(min(v),4), round(S.median(v),4), round(max(v),4)) for k, v in a.items()})
