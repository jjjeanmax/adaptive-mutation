"""Stub for lag86: verbatim ns/timeline (cadence85.py:24-49), targets (replay.py:57-65),
label_at_end (archive_transition_diagnostic_r08b.py:91-97); archives replaced by in-memory traces."""
from bisect import bisect_left
from decimal import Decimal
from pathlib import Path
HERE = Path(__file__).resolve().parent
P = HERE
GRID = [i * .2 for i in range(1, 121)]
DENSE = [i*.05 for i in range(4,481)]
PROFILES = ('nominal', 'higher_legit', 'slower_agent')
PHASES = range(6)
TRACES = {}
def check(ok, message):
    if not ok:
        raise ValueError(message)
def read(path):
    return TRACES[str(path)]
def _na(*a, **k): raise RuntimeError('stub')
runs = write = _na
def label_at_end(truth, end):
    # This is exactly the archived method.labels convention, including strict <.
    candidates = [row["state"] for row in truth if row["time_s"] < end]
    if not candidates:return None
    value = candidates[-1]
    if type(value) is not int or not 0 <= value < 6:raise ValueError("known archived q0-q5 or absent oracle required")
    return value

def targets(record, ends):
    truth = sorted(record['truth'], key=lambda x: x['time_s'])
    transitions = [b['time_s'] for a, b in zip(truth, truth[1:]) if b['state'] != a['state']]
    start = 0.
    for end in ends:
        q = label_at_end(truth, end)
        check(type(q) is int, 'missing label')
        yield q, any(start <= t < end for t in transitions)
        start = end

def ns(t):
    return Decimal(str(t))*1_000_000_000


def timeline(record, grid, obs):
    cuts = [ns(t) for t in grid]
    refs = sorted(record['truth'],key=lambda x:x['time_s'])
    spans = [(ns(x['time_s']),x['state']) for i,x in enumerate(refs)
             if x['time_s']<grid[-1] and (not i or refs[i-1]['state']!=x['state'])]
    ends = [t for t,q in spans[1:]] + [cuts[-1]]
    check(all(a<b for (a,_),b in zip(spans,ends)), 'invalid reference')
    labels = [q for q,_ in targets(record,grid)]
    stops = [ends[bisect_left(ends,t)] for t in cuts]
    arrivals, calls, service, waits = [], [], [], []
    free = 0
    for t,(lag,call) in zip(cuts,obs,strict=True):
        check(type(lag) is int and lag>0 and type(call) is int and call in range(7), 'trace row')
        idle = max(t,free)
        waits.append(idle-t)
        free = idle+lag
        arrivals.append(free)
        calls.append(call)
        service.append(lag)
    return dict(cuts=cuts,labels=labels,stops=stops,calls=calls,arrivals=arrivals,service=service,
                waits=waits,segments=[(*s,e) for s,e in zip(spans,ends)],
                family=record['family'],benign=record['scenario']==0)
