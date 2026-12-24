"""A flat formula from the available prefix, independent of the live state."""
from entry112 import prefix


def allowed(log, i, mode):
    x,y = log[i][3:5]
    explicit = 5 in (x,y)
    prior = i>0 and log[i-1][22]>=0
    if mode=='explicit':
        return explicit
    if mode=='prior':
        return prior
    if mode=='continuity':
        return prior and explicit
    if mode!='bridge':
        raise ValueError('unknown variant')
    previous = log[max(0,i-10):i]
    support = False
    for row in reversed(previous):
        if row[22]<0 or any(q in (0,1,2,3) for q in row[3:5]):
            break
        if row[3:5]==[4,4]:
            support = True
            break
    return prior and (explicit or support)


def selector(log,flags,reference):
    base = prefix(log,flags,reference,'front')
    def select(log,i,mode):
        if not allowed(log,i,mode):
            return reference[i]
        return base(log,i,'front')
    return select
