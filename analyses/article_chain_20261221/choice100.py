"""Independent prefix replay of the four rules from ENTRY100."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import grid99

RULES = ('control','follow','entry4','entry34','agree','short')


def choose(log,i,rule):
    if rule in ('control','follow'):
        return grid99.choose(log,i,rule)
    if rule not in RULES:
        raise ValueError('unknown rule')
    prior = i-(1 if rule=='short' else 4)
    previous = log[prior][3] if prior>=0 else 6
    target = (4,) if rule=='entry4' else (3,4)
    q = log[i][3]
    if q in target and q!=previous and log[i][4]==q:
        return i,q
    if i+1<len(log):
        new = log[i+1][3]
        if new in target and new!=previous and q in (6,new):
            agreed = log[i+1][4]==new
            if (agreed if rule=='agree' else q==6 or rule!='entry4'):
                return i+1,new
    return grid99.choose(log,i,'follow')


def primary(log):
    return [choose(log,j,'entry34') for j in range(0,len(log),4)]
