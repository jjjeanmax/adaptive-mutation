"""Separate waiting, running and completion. Empirical per-scope classifier.

Training records are pairs of state and application evidence at a fixed
instant. A missing start can imply waiting only under a completeness claim.
This is never a certificate of a live operation or an automatic action.
"""
from collections import Counter
from typing import NamedTuple
from phase_activity412 import Task, Receipt, tick, _valid, eligible, ALL

WAIT, LIVE, DONE, UNKNOWN = 1, 2, 4, 7
STATES = WAIT, LIVE, DONE


class Band(NamedTuple):
    low: int
    high: int


class Result(NamedTuple):
    states: int
    phases: int
    automatic_defender_action_authorized: bool = False


def decide(band, task, at, start, end, *, complete_start=False,
           verified_scope=False, phases=ALL, complete_answers=False):
    fail=Result(UNKNOWN,ALL)
    if (verified_scope is not True or not _valid(task) or not tick(at)
            or type(band) is not Band or not tick(band.low) or not tick(band.high)
            or band.low>band.high or not tick(phases) or not 1<=phases<=ALL):
        return fail
    try:
        s=eligible(task,start,at,0)
        e=eligible(task,end,at,0)
    except ValueError:
        return fail
    if e is not None:
        return fail if s is not None and e<s else Result(DONE,ALL)
    if complete_answers is not True:
        return fail
    if s is None:
        return Result(WAIT,ALL) if complete_start is True else fail
    if at-s<=band.low:
        return Result(WAIT,ALL)
    if at-s>band.high:
        return Result(LIVE,phases)
    return fail


def fit(rows, *, abstain_after_notice=False):
    """Maximize hits subject to the 80/5 conditions in each of three classes.

    The first column is a label, the second is 'answer', 'absent', or an
    integer notice age. Counts are for error and correct coverage per state.
    No unlabelled rows or implicit mapping of missing stamps to zero.
    """
    total,answered,absent=Counter(),Counter(),Counter()
    bins={}
    for y,x in rows:
        if not tick(y) or y not in STATES:
            raise ValueError('invalid label')
        total[y]+=1
        if x=='answer':
            answered[y]+=1
        elif x=='absent':
            absent[y]+=1
        elif tick(x) and x:
            bins.setdefault(x,Counter())[y]+=1
        else:
            raise ValueError('expected positive age or observation code')
    if not all(total[s] for s in STATES):
        return None
    values=[0,*sorted(bins)]
    # For L=0 all observed positive ages are initially deemed live.
    right=total-answered-absent
    left=absent.copy()
    best=None
    j=0
    for low in ([0] if abstain_after_notice else values):
        left.update(bins.get(low,{}))
        while (j<len(values)-1 and (values[j]<low
                or (answered[WAIT]+right[WAIT])*20>total[WAIT]
                or (left[DONE]+right[DONE])*20>total[DONE])):
            j+=1
            right.subtract(bins[values[j]])
        errors=(answered[WAIT]+right[WAIT],answered[LIVE]+left[LIVE],
                left[DONE]+right[DONE])
        hits=(left[WAIT],right[LIVE],answered[DONE])
        if all(e*20<=total[k] and h*5>=4*total[k]
               for k,e,h in zip(STATES,errors,hits)):
            item=(-sum(hits),values[j],low)
            if best is None or item<best:
                best=item
    return Band(best[2],best[1]) if best else None
