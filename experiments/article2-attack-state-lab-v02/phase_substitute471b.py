"""Evaluate alternate inputs before a pending calculation receives new data.

Evidence is three-valued. A missing version check is distinct from a known
obsolete source. This testable proxy is not evidence of a user's intent.
"""
from collections import defaultdict, deque

RECIPES = (('ready', ('local',)),
           ('ready', ('converted',)),
           ('converted', ('copy', 'adapter')))
SOURCES = ('local', 'copy', 'adapter')


def reachable(facts, recipes):
    """Least closure of positive rules. Cycles cannot seed themselves."""
    waiting = defaultdict(list)
    left = []
    queue = deque(facts)
    for index, (out, inputs) in enumerate(recipes):
        deps = set(inputs)
        left.append(len(deps))
        if not deps:
            queue.append(out)
        for node in deps:
            waiting[node].append((index, out))
    seen = set()
    while queue:
        node = queue.popleft()
        if node in seen:
            continue
        seen.add(node)
        for index, out in waiting[node]:
            left[index] -= 1
            if left[index] == 0:
                queue.append(out)
    return seen


def available(checks, recipes=RECIPES, target='ready'):
    """True for every completion, false for none, None if both are possible."""
    if any(v is not None and type(v) is not bool for v in checks.values()):
        raise ValueError('expected Boolean checks or missing observations')
    rules = tuple((out, tuple(inputs)) for out, inputs in recipes)
    lo = reachable((k for k, v in checks.items() if v is True), rules)
    if target in lo:
        return True
    hi = reachable((k for k, v in checks.items() if v is not False), rules)
    return None if target in hi else False


def estimate(op, usable):
    """Restricted to a pair of scenarios: routine or the indicated operation."""
    if op not in ('C', 'D', 'X', 'R') or (usable is not None and type(usable) is not bool):
        raise ValueError('outside the paired trial')
    alternative = 32 if op == 'R' else 2
    if usable is None:
        return 1 | alternative
    return alternative if usable else 1
