"""V: event clock fields in C6 decision observations (stdlib)."""
import json, sys
from pathlib import Path
root = Path(sys.argv[1]); n = lt = 0; d1 = d2 = 0.
for ser in sorted(p for p in root.glob('ci_*/attempt_*/main_*') if p.is_dir()):
    plan = json.loads((ser/'plan.json').read_text()); m = json.loads((ser/'collection_complete.json').read_text())['episodes']
    for spec in plan[:m]:
        if spec['case_id'] != 'C6_benign_only': continue
        for e in json.loads((ser/'runs'/(spec['run_id']+'.json')).read_text())['decision_observation']['events']:
            n += 1; lt += e['occurred_s'] < e['received_s']
            d1 = max(d1, e['received_s'] - e['occurred_s']); d2 = max(d2, e['occurred_s'] - e['request_started_s'])
print(dict(events=n, occurred_lt_received=lt, max_recv_minus_occ=d1, max_occ_minus_start=d2))
