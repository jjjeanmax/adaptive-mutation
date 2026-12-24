"""An independent observation-prefix replay of the six policies, no labels."""
from pair102 import choose as earlier

RULES = ('agree','three','both','cautious','repeat','slope')


def select(log,i,mode):
    if mode not in RULES:
        raise ValueError('invalid comparison')
    if mode in RULES[:3]:
        return earlier(log,i,mode)
    k,q = earlier(log,i,'both')
    if q!=4 or log[k][22]<10000 or mode=='slope' and k>0 and log[k-1][22]>=log[k][22]:
        return k,q
    if mode=='repeat' and k-i<2 and k+1<len(log):
        row = log[k+1]
        return k+1,4 if row[3]==4 and 0<=row[22]<10000 else 6
    return k,6
