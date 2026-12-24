"""Independent prefix-only implementation for uninterrupted observation archives."""
from choose104 import select as history

RULES = ('agree', 'both', 'sustained', 'expire', 'access', 'renew')


def select(log, i, mode):
    if mode not in RULES:
        raise ValueError('unknown selector')
    if mode in RULES[:3]:
        return history(log, i, mode)
    k, q = history(log, i, 'sustained')
    if mode == 'renew':
        if q == 1 and log[k][4] != 1 and k+1 < len(log) and k-i < 2:
            return k+1, 1 if log[k+1][3] == 1 else 6
        return k, q
    if q == 1 and k >= 5 and all(log[j][3] == 1 and log[j][4] == 6 and log[j][22] >= 0
                                 for j in range(k-5,k+1)):
        return k, 6
    if mode == 'access' and q == 6 and k == i+2:
        window = log[i:k+1]
        marks = [set(x[3:5]) - {6} for x in window]
        if (all(x[22] >= 0 for x in window) and set.union(*marks) == {2}
                and marks[-1] and sum(map(bool,marks)) >= 2):
            return k, 2
    return k, q
