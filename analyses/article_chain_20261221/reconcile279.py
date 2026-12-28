"""Replay the same inputs after rejecting contradictions on the waiting prefix."""
import json
from pathlib import Path
import sys
import capture279 as capture
from capture279 import a, check, HERE, verify_or_write

INITIAL = 'd6185f20259c01d52157953f1d239a043582af7b05cbcac15ad0bae822d82a10'
DEST = HERE/'forecasts279_checked.json'
FILE = 'phase_request_operation_history.py'


def reconcile(saved, current):
    check(saved['pins'][FILE] != current['pins'][FILE])
    check(saved['pins'] | {FILE:current['pins'][FILE]} == current['pins'])
    check(saved['fields'] == list(current['fields']) == list(capture.FIELDS))
    check(saved['corporate'] is saved['delivery'] is None)
    changes = {}
    for group in ('normal', 'records'):
        check(saved[group].keys() == current[group].keys())
        changes[group] = {k:v for k, v in current[group].items()
                          if list(v) != saved[group][k]}
    return dict(initial=INITIAL, pins=current['pins'], changes=changes,
                check_code=a.c.digest(Path(__file__)))


def open_checked():
    check(a.c.digest(capture.DEST) == INITIAL)
    saved = json.loads(capture.DEST.read_bytes())
    proof = json.loads(DEST.read_bytes())
    check(proof['initial'] == INITIAL and proof['check_code'] == a.c.digest(Path(__file__)))
    check(proof['pins'] == capture.pins())
    check(saved['pins'] | {FILE:proof['pins'][FILE]} == proof['pins'])
    for group in ('normal', 'records'):
        check(proof['changes'][group].keys() <= saved[group].keys())
        saved[group].update(proof['changes'][group])
    saved['pins'] = proof['pins']
    return saved


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    check(a.c.digest(capture.DEST) == INITIAL)
    saved = json.loads(capture.DEST.read_bytes())
    current = capture.capture(Path(sys.argv[1]))
    report = reconcile(saved, current)
    print(verify_or_write(DEST, report, len(sys.argv) == 3))
    print({k:len(v) for k,v in report['changes'].items()})
