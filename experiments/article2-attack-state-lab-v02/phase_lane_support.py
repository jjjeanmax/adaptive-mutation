"""A withholding rule for unsupported survey decisions on bound lines."""
from phase_lane_links import UNKNOWN, check


def evidence(lane, edges, slot):
    check(type(slot) is int and slot in (0,1))
    seen=set()
    reads=set()
    denied=False
    accepted=False
    for j,(_,status) in enumerate(lane):
        item=edges.get((slot,j))
        if item is None:
            continue
        verb,obj=item[:2]
        seen.add(obj)
        if 200<=status<300:
            if verb==0:
                reads.add(obj)
            if verb==1:
                accepted=True
        elif status in (401,403,404):
            denied=True
    return (len(seen)>1 or denied, accepted or len(reads)>1)


def restrict(code, support, *, bound):
    check(type(code) is int and 0<=code<=UNKNOWN)
    if bound is not True:
        return UNKNOWN
    check(type(support) is tuple and len(support)==2 and all(type(x) is bool for x in support))
    if (code==1 and not support[0]) or (code==3 and not support[1]):
        return UNKNOWN
    return code
