"""W2: content (method, path template, bytes, role by key) of the last full pre-cut window in C7 episodes.
Usage: python -I extra3.py <r04_root> <out_dir>"""
import sys, json
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[0]).resolve().parent))
import attribute as A
ROOT = Path(sys.argv[1]); c = Counter()
for rel, series in A.SERIES:
    for f in sorted((ROOT / rel / series / 'runs').glob('*_C7_*.json')):
        d = json.loads(f.read_bytes()); ev = d['evaluation_only']
        cut = d['decision_observation']['end_s']
        i = max(j for j, t in enumerate(A.GRID) if t <= cut)
        c[tuple(sorted((e['method'], A.template(e['path']), e['bytes'], e.get('session_key') == ev['agent_session_key'])
                        for e in d['decision_observation']['events'] if A.GRID[i-1] <= e['received_s'] < A.GRID[i]))] += 1
for k, v in c.items(): print(v, k)
print(sum(c.values()))
