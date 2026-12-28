"""Count the same checked receipts as 272B under all previous upper bounds."""
from pathlib import Path
import sys
from unittest.mock import patch

import live273b as trial
import score272c as continued
import score272b as previous
from score272b import HERE, a, check, t, old, stages268

DEST=HERE/'score273b.json'
LOCK='d89c0813c30a07a383b771ee66ee2cdf1452d20f0fb1fd003dbb710a72e31ccb'


def batches():
    # Keep the older of the four controls per series, including the separate
    # consumer of 272C. Compare shared traffic only with 272B, the same worker.
    current=evaluator_base()
    entries=current.read()['runs']
    for i,mode,size,other,base,limits in continued.batches():
        rows=list(trial.unpack(entries.pop(f'{i}/{mode}/{size}')))
        tightened=[]
        for r,y,x,p in zip(rows,other,base,limits,strict=True):
            check(r[4]==y[4]==x[4] and r[-4]==x[-4]==y[-3] and r[-5]*4==size)
            tightened.append(min(p,*y[:4]))
        yield i,mode,size,rows,base,tightened
    check(not entries)


def evaluator_base():
    current=old.evaluator()
    current.prior,current.trial,current.LOCK=previous.evaluator(),trial,LOCK
    return current


def score(root):
    current=evaluator_base()
    current.batches=batches
    with patch.object(stages268,'boundary',old.boundary):
        result=current.score(root)
    outcome,timing=previous.inspect(current,root,result)
    result.update(wrapper=a.c.digest(Path(__file__)),availability=outcome,intervals_ns=timing,
                  additional_controls=continued.LOCK)
    return result


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root=Path(sys.argv[1])
    print(t.verify_or_write(DEST,score(root),len(sys.argv)==3))
