"""Two timing origins, never credit a correction to the original decision."""
from collections import Counter, defaultdict
from statistics import median
from capture389 import scenarios, check
from capture389b import ARMS
from score389 import oracle, DEADLINE


def score(rows, n):
    counts, matched, times, pairs = defaultdict(Counter), defaultdict(Counter), defaultdict(list), {}
    for (key, measured, order, effect), spec in zip(rows, scenarios(n), strict=True):
        check(key == spec[0] and sorted(order) == sorted(ARMS) and oracle(spec)[3] == effect)
        actual = {(None, 1):2, (1, 2):1}[effect[2:]]
        block, family, choice, revision, work, flip = key
        mode = "fixed" if choice in (0, 3) else "either"
        event = f"{revision}/{work}/{mode}"
        groups = [event, "total", "work/"+str(work), revision+"/"+mode, "choice/"+str(choice)]
        sample = {}
        pairs.setdefault(key[:-1], {})[flip] = (actual, groups, sample)
        control_reg, _, _, control_send = measured[0][1]
        check(control_reg >= 0 and control_send >= 0)
        times[f"{revision}/{work}/control/available"].append(control_send)
        check(len({x[0] for x in measured[1:]}) == 1)
        for name, (masks, clock) in zip(ARMS[1:], measured[1:], strict=True):
            reg, first, last, send = clock
            check(reg >= 0 and 0 <= first <= last <= send and all(m in (1,2,3) for m in masks))
            for stage, mask, at in zip(("first", "last"), masks, (first, last), strict=True):
                own = at < min(send, DEADLINE)
                margin = min(DEADLINE, send, control_send) - at
                whole = min(DEADLINE, reg+send, control_reg+control_send) - reg - at
                right = int(mask == actual)
                excluded = int(not mask & actual)
                timely = int(margin > 0 and whole > 0)
                tag = name+"/"+stage
                sample[tag] = (right, right*timely, right*int(margin > 0))
                for g in groups:
                    counts[f"{g}/{actual}/{tag}"].update(
                        n=1, correct=right, excluded=excluded, unknown=1-right-excluded,
                        own=right*int(own), dispatch=right*int(margin > 0), strict=right*timely,
                        possible=timely)
                if stage == "last":
                    prefix = f"{revision}/{work}/{name}/"
                    for label, amount in (("prepare",reg), ("after",at),
                                          ("margin",margin), ("whole",whole)):
                        times[prefix+label].append(amount)
    check(len(rows) == 2*len(pairs) == 240*n)
    for pair in pairs.values():
        a, b = pair[0], pair[1]
        check(a[0] != b[0] and a[1] == b[1])
        for method, (c,t,p) in a[2].items():
            d,u,q = b[2][method]
            for group in a[1]:
                matched[group+"/"+method].update(n=1, both=c*d, strict=t*u, dispatch=p*q)
    return dict(rows=dict(counts),pairs=dict(matched),
                time_ns={k:dict(n=len(v),median=median(v),p05=sorted(v)[(len(v)-1)//20],
                              p95=sorted(v)[19*(len(v)-1)//20]) for k,v in times.items()})
