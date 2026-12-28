"""Count the same checked receipts as 272B under all previous upper bounds."""
from pathlib import Path
import sys
from unittest.mock import patch

import live276b as trial
from live270d import SPIN_NS
from phase_request_probe_layout import boundary
import score273b as before
trial.SPIN_NS=SPIN_NS
import score272c as continued
import score272b as previous
from score272b import HERE, a, check, t, old, stages268

DEST=HERE/'score276b.json'
LOCK='f377ee746b55ad8312a5be5db261bbb3f9e69966618686fffdda231cf8b96f8d'


def batches():
    # Preserve all earlier time bounds including the four controls in 273B.
    current=evaluator_base()
    entries=current.read()['runs']
    for i,mode,size,other,base,limits in before.batches():
        rows=list(trial.unpack(entries.pop(f'{i}/{mode}/{size}')))
        tightened=[]
        for r,y,x,p in zip(rows,other,base,limits,strict=True):
            check(r[4]==y[4]==x[4] and r[-4]==x[-4]==y[-4] and r[-5]*4==size)
            tightened.append(min(p,*y[:4]))
        yield i,mode,size,rows,other,tightened
    check(not entries)


def evaluator_base():
    current=old.evaluator()
    current.prior,current.trial,current.LOCK=before.evaluator_base(),trial,LOCK
    return current


def score(root):
    current=evaluator_base()
    current.batches=batches
    with patch.object(stages268,'boundary',boundary):
        result=current.score(root)
    outcome,timing=previous.inspect(current,root,result)
    result.update(wrapper=a.c.digest(Path(__file__)),availability=outcome,intervals_ns=timing,
                  additional_controls=continued.LOCK)
    return result


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root=Path(sys.argv[1])
    print(t.verify_or_write(DEST,score(root),len(sys.argv)==3))
