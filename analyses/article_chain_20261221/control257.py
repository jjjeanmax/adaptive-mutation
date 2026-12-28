"""Evaluate the frozen filters on the five ordinary reading schedules of control246.

The observer receives only a service change bit, verb, handler family and
previously returned status. All 243 routes per schedule collapse to one
observable route. A conflict with task binding cannot select a unique phase.
"""
from collections import Counter
import json
from pathlib import Path
import sys

from score257 import cap, COLUMNS, HERE, a, check, verify_or_write, sealed
from phase_request_sequence_filter import ALL
from phase_request_handler_history import CATALOG, OPEN
from phase_request_return_rank import History, advance, COUNT, METHOD
from control246 import CASES


def schedule(model,case):
    check(case in CASES)
    if case=='conflict':
        return [model.issue(set(),'GET',0,CATALOG)]*5
    past = History()
    opening = (METHOD['POST'],0,0) if case=='lost_open' else (METHOD['POST'],1,OPEN)
    past = advance(past,1,opening,0)
    groups = ((0,1),(2,),(3,),(4,)) if case=='tied' else tuple((i,) for i in range(5))
    result = []
    for t,group in enumerate(groups,2):
        signals = []
        for i in group:
            k = 0 if i==0 and case=='lost_first' else CATALOG
            result.append(model.issue({(past.history,)},'GET',0,k))
            signals.append((METHOD['GET'],1 if k else 0,k))
        for signal in signals:
            past = advance(past,t,signal,0)
    return result


def compare():
    sealed()
    model = cap.estimator()
    cases = {}
    for case in CASES:
        rows = schedule(model,case)
        check(len(rows)==5)
        cases[case] = {}
        for arm,col in zip(COLUMNS,zip(*rows,strict=True),strict=True):
            check(case!='conflict' or all(v==ALL for v in col))
            cases[case][arm] = dict(masks=col,correct=col.count(1),excluded=sum(not v&1 for v in col),
                                    false_q3=col.count(8))
    return dict(cases=cases,model=a.c.digest(cap.f.MODEL),script=a.c.digest(Path(__file__)),
                source=a.c.digest(HERE/'control246.py'),delivery=None,corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(HERE/'control257.json',compare(),len(sys.argv)==2))
