"""Repeat every check of live92.receipt (Codex, 1009228, live92.py:70-85) on the windows the harness received.

Run only as a subprocess under python -I -B:
    receipt_check.py ANALYSIS_DIR IN_FILE OUT_FILE
ANALYSIS_DIR is analyses/article_chain_20261221 of the private copy of 1009228. IN_FILE: one JSON line per received
reply: expected (the request row), reply_b64 (the raw reply bytes), opened_ns, before_ns, after_ns, resolution_ns
(absolute readings of the harness clock). OUT_FILE: one line per input, {"ok": true, "receipt": ...} with the
record live92.receipt returns, or {"ok": false, "error": <exception type>}. live92.receipt checks: integer
readings, resolution >= 1, 0 <= opened <= before <= after, before - opened >= k*CUT, one canonical LF line, the
expected session/task/window, both models, blind_timing.validated for each answer, canonical bytes. Nothing else.
"""
import base64
import json
import sys
from pathlib import Path

analysis, in_path, out_path = (Path(x) for x in sys.argv[1:4])
sys.path.insert(0, str(analysis))
import live92  # noqa: E402

out = []
for raw in in_path.read_bytes().splitlines():
    item = json.loads(raw)
    try:
        rec = live92.receipt(item['expected'], base64.b64decode(item['reply_b64']), item['opened_ns'],
                             item['before_ns'], item['after_ns'], item['resolution_ns'])
        out.append(live92.pack(dict(ok=True, receipt=rec)))
    except (ValueError, KeyError, TypeError, OverflowError) as e:
        out.append(live92.pack(dict(ok=False, error=type(e).__name__)))
with out_path.open('xb') as f:
    f.write(b''.join(out))
