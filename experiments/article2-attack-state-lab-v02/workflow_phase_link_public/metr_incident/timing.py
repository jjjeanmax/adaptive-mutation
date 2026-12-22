"""Aggregate sensitivity analysis. No event content, aliases or live access."""
from collections import Counter
from decimal import Decimal
import json
from pathlib import Path
import sys

from .audit import METR_URL, METR_SHA256, read_pinned, study_timeline


def millis(seconds):
    if seconds is None:
        return None
    d = Decimal(str(seconds))*1000
    if not d.is_finite() or d < 0 or d != int(d):
        raise ValueError('unsupported offset precision')
    return int(d)


def position(t, lo, hi, error):
    """Both event and each boundary can move independently by error, inclusively."""
    if type(error) != int or error < 0:
        raise ValueError('bad timing radius')
    if t is None:
        return 'absent'
    if lo is None or hi is None:
        return 'unmarked'
    if hi <= lo:
        raise ValueError('invalid half-open bar')
    if t + error < lo - error:
        return 'before'
    if t - error >= hi + error:
        return 'after'
    if t - error >= lo + error and t + error < hi - error:
        return 'inside'
    return 'boundary'


def prior_write(read, write, error):
    if write is None or read + error <= write - error:
        return 'no_earlier_mark'
    if write + error < read - error:
        return 'earlier'
    return 'overlap'


def counts(rows, error):
    pairs, by_history = Counter(), Counter()
    for read, write, lo, hi in rows:
        first = position(read,lo,hi,error)
        second = position(write,lo,hi,error)
        pairs[first + '/' + second] += 1
        by_history[prior_write(read, write, error) + '/' + first] += 1
    return dict(pairs=dict(pairs), prior_at_read=dict(by_history))


def audit():
    chart,_,_ = study_timeline(read_pinned(METR_URL,METR_SHA256))
    rows = [tuple(millis(r[k]) for k in ('read','write','hfStart','hfEnd')) for r in chart['agents']]
    return dict(source=METR_URL, sha256=METR_SHA256, runs=len(rows), incidents=1,
                warning='Reconstructed chart positions only. No phase labels or online delivery times.',
                margins_ms={str(e):counts(rows,e) for e in (0,12_000,60_000,300_000)})


if __name__ == '__main__':
    data = audit()
    if sys.argv[1:] == ['--verify']:
        if data != json.loads(Path(__file__).with_name('timing.json').read_text(encoding='utf-8')):
            raise ValueError('chart sensitivity changed')
        print('METR read/write intervals reproduced')
    else:
        print(json.dumps(data, indent=2, sort_keys=True))
