"""Flat calculation from the prefix of a continuous, full-source log."""
from choose105 import select as previous
RULES = ('agree','access','concordant','repeated','latest','extended')


def select(log, i, mode):
    if mode not in RULES:
        raise ValueError('unknown rule')
    if mode in RULES[:2]:
        return previous(log,i,mode)
    k,q = previous(log,i,'access')
    if k-i != 2 or q != 6:
        return k,q
    sample = log[i:k+1]
    codes = {c for row in sample for c in row[3:5]} - {6}
    valid = min(row[22] for row in sample)
    if len(codes) != 1 or valid < 0:
        return k,q
    z = codes.pop()
    if z not in (3,4,5) or z == 4 and valid >= 9000:
        return k,q
    same = log[k][3] == z == log[k][4]
    hits = sum(z in row[3:5] for row in sample)
    first = log[k][3] == z
    ok = {'concordant':same, 'repeated':first and (hits >= 2 or same),
          'latest':first, 'extended':first or (hits >= 2 and log[k][4] == z)}
    return k,z if ok[mode] else q
