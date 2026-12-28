"""Identify the binding conditions of 272D without changing forecasts."""
from collections import Counter
import json
from pathlib import Path
import sys
from unittest.mock import patch

import capture272d as live
import phase_request_relative_risk as method
from capture272d import a, check, HERE, old, previous, verify_or_write
from phase_request_transition_risk import Lifetimes
from score272d import LOCK

DEST = HERE/'diagnose272d.json'


def reason(tables,x,y,d):
    cells = tuple(t.counts(x,y,d) for t in tables)
    low = any(n<19 for n,k in cells)
    expiry = any(n>=19 and 20*(k+1)>n+1 for n,k in cells)
    return ('both' if expiry else 'sample') if low else ('expiry' if expiry else 'allowed')


def diagnose(root):
    check(a.c.digest(live.DEST)==LOCK)
    saved=json.loads(live.DEST.read_bytes())
    original=json.loads(previous.DEST.read_bytes())
    check(saved['pins']==live.pins())
    prior=json.loads(live.s.DEST.read_bytes())
    absolute=tuple(map(Lifetimes,prior['tables']))
    relative=tuple(map(method.Ratios,saved['tables']))
    tree=previous.CompletionModel(json.loads(old.p.f.MODEL.read_bytes()))
    rules=previous.format262.table()
    mask=method.proposal
    counts=Counter()

    def found(old,chain,past,at,tables):
        estimate=mask(old,chain,past,at,tables)
        if estimate.available:
            x,y,d=past.last-past.opened,at-past.opened,past.opened-past.start
            why=reason(tables,x,y,d)
            check((why=='allowed')==(estimate.scaled!=estimate.baseline))
            counts[why]+=1
            counts['risk/'+why]+=int(estimate.risk!=estimate.baseline)
        return estimate

    with patch.object(method,'proposal',found),patch.object(old,'RoutineChain',
            live.partial(method.RelativeRisk,tables=absolute,relative=relative)):
        for i,rec in enumerate(a.ARCH.m.source(root)):
            tag=f'{i}/clean'
            expected=live.unpack(saved['records'][tag],original['records'][tag])
            check(list(old.replay(rec,i,'clean',tree,rules))==expected)
    return dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),clean=counts)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,diagnose(Path(sys.argv[1])),len(sys.argv)==3))
