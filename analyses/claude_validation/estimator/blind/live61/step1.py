"""Run the three commands of LIVE92.md from the private copy and save their outputs. Synthetic, not a measurement.

Run: python -I -B step1.py SRC_DIR OUT_JSON
SRC_DIR is the output directory of build_copy.py (copy1009228/, score8_f49b009/score8.py).
"""
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

src, out = Path(sys.argv[1]), Path(sys.argv[2])
A = src / 'copy1009228' / 'analyses' / 'article_chain_20261221'
pinned = src / 'score8_f49b009' / 'score8.py'
runs = []
for name, args in (('check', ['live92.py', '--check']), ('test', ['test_live92.py', '-q']),
                   ('score8', ['test_live92.py', '--score8', str(pinned)])):
    t = time.perf_counter()
    r = subprocess.run([sys.executable, '-I', '-B', *args], cwd=A, capture_output=True, timeout=600)
    wall = time.perf_counter() - t
    item = dict(command='python -I -B ' + ' '.join(args[:2]) + (' score8@f49b009' if name == 'score8' else ''),
                rc=r.returncode, wall_ms=round(wall * 1000), stderr_tail=r.stderr.decode(errors='replace')[-300:])
    if name != 'test' and r.returncode == 0:
        item['output'] = json.loads(r.stdout)
    runs.append(item)
res = dict(version='live61-F-step1/1', python=sys.version.split()[0],
           score8_f49b009_sha256=hashlib.sha256(pinned.read_bytes()).hexdigest(), runs=runs)
out.write_bytes((json.dumps(res, indent=1, sort_keys=True) + '\n').encode())
print(json.dumps([(x['command'], x['rc'], x['wall_ms']) for x in runs]))
