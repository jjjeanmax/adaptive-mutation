"""Independent prefix selection for continuous replay. Split on a source gap."""
from pair102 import choose

RULES = ('agree', 'three', 'both', 'sustained', 'echo', 'linked')


def select(log, i, mode):
    if mode not in RULES:
        raise ValueError('unknown rule')
    if mode in RULES[:3]:
        return choose(log, i, mode)
    k, q = choose(log, i, 'both')
    history = []
    for j in range(k, max(-1, k-3), -1):
        if log[j][22] < 0:
            break
        history.append(log[j])
    if not history:
        return k, q
    values = [x[22] for x in history]
    if q == 4:
        if mode == 'echo':
            suppress = 10000 <= values[0] <= max(values[1:], default=-1)
        else:
            suppress = len(values) == 3 and min(values) >= 9000
        return k, 6 if suppress else 4
    if mode == 'linked' and q == 6 and k == i+2 and 5 in log[k][3:5]:
        if all({x[col] for x in history} - {6} == {5} for col in (3, 4)):
            return k, 5
    return k, q
