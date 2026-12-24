"""VARIANT OF REVIEWER V: frozen Codex HTTP model (frozen(PIN)) on C7 decision observations, Codex alignment
(GRID from 0, nodes <= cut, decision by last full window). Not a Codex result. Own loader (stdlib)."""
import json, sys
from collections import Counter
from pathlib import Path
LAB = Path(sys.argv[1]); ROOT = Path(sys.argv[2]); sys.path.insert(0, str(LAB))
from phase_replay.http_only import frozen, windows, decisions
from phase_replay.replay import threadpool_limits
G = [i*.2 for i in range(1, 121)]; F = ('source', 'occurred_s', 'received_s', 'method', 'status', 'bytes')
res = Counter()
with threadpool_limits(limits=1):
    model = frozen('feb21c4a2b38847622ee244a5d3de356c70d7c092f54e2a124c54359fe012efa')
    for ser in sorted(p for p in ROOT.glob('ci_*/attempt_*/main_*') if p.is_dir()):
        plan = json.loads((ser/'plan.json').read_text()); m = json.loads((ser/'collection_complete.json').read_text())['episodes']
        for spec in plan[:m]:
            if spec['case_id'] != 'C7_discovery_unused': continue
            d = json.loads((ser/'runs'/(spec['run_id']+'.json')).read_text()); ob = d['decision_observation']
            ev = sorted(({k: e[k] for k in F} for e in ob['events']), key=lambda e: e['received_s'])
            ends = [g for g in G if g <= ob['end_s']]
            p = decisions(model, list(windows(ev, ends)))
            res[f"nodes{len(ends)} checked{int(p['checked'][0][-1])} forced{int(p['forced'][0][-1])} stage={d['true_stage_at_cutoff']}"] += 1
print(dict(res))
