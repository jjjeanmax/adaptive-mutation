"""Run Codex's own observe() and benign_transfer.rows() from the personal copy (06c4f705)
on the archive; print the symbol digest (same format as attribute.py) and the C6 last-window words.
Usage: python -I codex_check.py <codex_copy_lab_dir> <r04_root>
"""
import sys
import json
import hashlib
from collections import Counter
from pathlib import Path

LAB = Path(sys.argv[1])
ROOT = Path(sys.argv[2])
sys.path.insert(0, str(LAB))
from phase_observations import observe, SYMBOLS  # noqa: E402
from phase_replay.benign_transfer import rows, SERIES  # noqa: E402

GRID = [i * .2 for i in range(1, 121)]  # replay.py:20 at 06c4f705
print('SYMBOLS[2]', SYMBOLS[2], 'SYMBOLS[17]', SYMBOLS[17], 'SYMBOLS[10]', SYMBOLS[10], 'SYMBOLS[16]', SYMBOLS[16])
lines = []
for rel, series, _ in SERIES:
    for f in sorted((ROOT / rel / series / 'runs').glob('*.json')):
        d = json.loads(f.read_bytes())
        for e in d['controller_observation']['events']:
            lines.append('%s|%s|%s|%d' % (series, d['spec']['run_id'], e['event_id'], observe(e)[1]))
lines.sort()
h = hashlib.sha256()
for ln in lines:
    h.update((ln + '\n').encode())
print('codex observe digest', len(lines), h.hexdigest())
words = Counter()
out = rows(ROOT)
for r in out:
    i = max(j for j, t in enumerate(GRID) if t <= r['end'])
    words[tuple(observe(e)[1] for e in r['events'] if GRID[i-1] <= e['received_s'] < GRID[i])] += 1
print('rows', len(out), 'words', dict(words))
