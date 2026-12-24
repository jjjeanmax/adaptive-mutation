"""Independent formula for a continuous prefix, including the last request."""
from choose106 import select as parent
RULES = ('agree', 'repeated', 'renew1', 'trace5', 'confirm', 'weighted')


def select(log,i,mode):
    if mode not in RULES:
        raise ValueError('unknown recheck policy')
    if mode in RULES[:2]:
        return parent(log,i,mode)
    k,q = parent(log,i,'repeated')
    now = log[k]
    if q == 1 and mode != 'trace5' and k-i < 2 and k+1 < len(log) and now[4] != 1:
        return k+1, 1 if log[k+1][3] == 1 else 6
    if mode == 'renew1' or k-i != 2 or q != 6:
        return k,q
    # In a continuous trace a q4 suppressed as competing cannot have
    # a q5 or an empty pair on this same last cut.
    symbols = set(now[3:5]) - {6}
    if symbols != {5} and not (mode == 'weighted' and not symbols and now[22]>=500000):
        return k,q
    for j in range(k,max(-1,k-10),-1):
        if log[j][22]<0:
            break
        if log[j][3]==log[j][4]==5:
            return k,5
    return k,q
