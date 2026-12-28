"""Preserve all original pinned files and apply the one assertion fix in memory."""
from hashlib import sha256
import json
from pathlib import Path

HERE=Path(__file__).parent
audit=HERE/'audit295u.py'
pins=json.loads((HERE/'pins295u.json').read_bytes())
original=audit.read_text('utf8')
if sha256(original.encode()).hexdigest()!=pins['code']['audit295u.py']:
    raise ValueError('pinned source changed')
fixed=original.replace("check(not timely or ref['confirmed'])",
                       "check(not (timely and ok) or ref['confirmed'])")
if sha256(fixed.encode()).hexdigest()!='c482ef81bbf34a24ad8be2227b2af36de2dfc1c2b3ce2c8d5ec0074408328615':
    raise ValueError('unexpected change')
exec(compile(fixed, str(audit), 'exec'), {'__name__':__name__,'__file__':str(audit)})
