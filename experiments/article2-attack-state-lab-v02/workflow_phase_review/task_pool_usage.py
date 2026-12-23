"""Passive two-account attribution from a closed batch and net consumption.

The caller supplies independently enrolled sources, a complete non-overlapping
batch, local registration times and known costs, never a disposition label.
Amounts are integral. No decision here grants a resource or triggers action.
"""
from .task_acceptance import Finding, number, text


def _fresh(entry, at, age):
    return (type(entry) is list and len(entry)==2 and number(at) and number(age)
            and number(entry[0]) and 0 < at-entry[0] < age and type(entry[1]) is dict)


def _key(k):
    return type(k) is list and len(k)==7 and all(map(text,k))


def _pair(units):
    return (type(units) is list and len(units)==2 and all(map(text,units))
            and units[0]!=units[1])


def amendment(attempt, queue, entry, *, at, max_age):
    """Explicit version change is a comparator, never an inferred intention."""
    if not (_key(attempt) and _pair(queue) and _fresh(entry,at,max_age)):
        return Finding(None,'unavailable')
    m=entry[1]
    if (m.keys()!={'attempt','old','new','reverse'} or m['attempt']!=attempt
            or not number(m['old']) or not number(m['new']) or (m['old'],m['new'])!=(1,2)
            or type(m['reverse']) is not bool):
        return Finding(None,'wrong_change')
    return Finding(queue[int(m['reverse'])],'explicit',entry[0]+max_age)


def allocation(attempt, attempts, costs, accounts, entry, *, at, max_age):
    """Find all possible recipients for one attempt without picking a witness.

    The externally fixed order of the two account counters is part of the
    feed contract. A joint delta is valid only for the exact ordered batch.
    Keep a bit for each reachable first-account total without the given task.
    """
    if not _fresh(entry,at,max_age):
        return Finding(None,'unavailable')
    if not (_key(attempt) and type(attempts) is list and 1<=len(attempts)<=128
            and all(_key(k) and k[:3]==attempt[:3] for k in attempts)
            and len({k[3] for k in attempts})==len(attempts) and attempt in attempts
            and _pair(accounts) and type(costs) is list and len(costs)==len(attempts)
            and all(number(c) and 0<c<=65536 for c in costs) and sum(costs)<=65536):
        return Finding(None,'invalid_batch')
    m=entry[1]
    if (m.keys()!={'attempts','revision','delta'} or m['attempts']!=attempts
            or not number(m['revision']) or m['revision']!=2):
        return Finding(None,'different_batch')
    delta=m['delta']
    if (type(delta) is not list or len(delta)!=2 or not all(map(number,delta))
            or sum(delta)!=sum(costs)):
        return Finding(None,'imbalance')
    possible=1
    for k,c in zip(attempts,costs):
        if k!=attempt:
            possible |= possible << c
    remainder=delta[0]-costs[attempts.index(attempt)]
    left=remainder>=0 and bool((possible >> remainder) & 1)
    right=bool((possible >> delta[0]) & 1)
    if left==right:
        return Finding(None,'ambiguous' if left else 'impossible')
    return Finding(accounts[int(right)],'unique',entry[0]+max_age)
