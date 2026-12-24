"""Independent prefix-only reconstruction of WAIT111 on uninterrupted streams."""
from choose107 import select as previous


def select(log, i, mode):
    if mode in ('agree', 'repeated', 'confirm'):
        return previous(log, i, mode)
    if mode not in ('return0', 'settle5', 'watch5'):
        raise ValueError('unknown selector')
    j, q = previous(log, i, 'confirm')
    if j < 2:
        return j, q
    a, b, c = log[j-2:j+1]
    if (q == 0 and mode != 'settle5' and c[4] == 6
            and min(a[22], b[22], c[22]) >= 50_000):
        return j, 6
    # An unconfirmed q4 and a competitive rejection of q4 cannot be
    # mistaken for evidence of q5 here if the current code itself is 4.
    if (q == 6 and mode != 'return0' and j == i+2 and a[22] >= 0
            and min(b[22], c[22]) >= 500_000):
        pair = (b[3], b[4], c[3], c[4])
        if 5 in pair and all(code == 5 or code == 6 for code in pair):
            return j, 5
    return j, q
