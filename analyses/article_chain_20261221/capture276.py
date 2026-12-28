"""Freeze call-origin diagnoses without consulting evaluation labels."""
from pathlib import Path
import json
import sys
from collections import Counter
from unittest.mock import patch

import capture274b as previous
from capture273 import HERE,f,p,old,QWEN,HUMAN,BATCH,NEW,verify_or_write,check
from phase_order_argument_origin import ARMS as BASE, UNKNOWN
from phase_order_revision_scope import ARMS,Check


def episode(rows,linked):
    from phase_order_argument_origin import NONE,FLAG
    if not rows:
        return (UNKNOWN,)*len(ARMS)
    check(all(len(x)==len(ARMS) and all(type(v) is int and v in (FLAG,UNKNOWN,NONE) for v in x) for x in rows))
    return tuple(FLAG if FLAG in col else UNKNOWN if UNKNOWN in col else NONE for col in zip(*rows,strict=True))

LOCK='2ce88b20dd8e335cae140eab35773713fc162ddc7531e2a103cc2e1789eea78b'
DEST=HERE/'forecasts276.json'


def factory(groups):
    get=previous.previous.index(groups)
    return lambda task,plan:Check(get(task,plan),get(task,plan))


def prior(reader, history):
    # Reconstruct the same history cut as 272A, plus prior calls in this revision.
    pending=None
    for m in history:
        if m['role']=='assistant' and pending is None:
            calls=m.get('tool_calls') or ()
            if len(calls)>1:
                return False
            if calls:
                pending=calls[0].get('name')
                if type(pending) is not str or not pending:
                    return False
                reader.predict(pending,calls[0]['arguments'])
        elif (m['role']=='tool' and pending is not None and m.get('name')==pending
              and type(m.get('content')) is str):
            reader.observe(m['content'])
            pending=None
        else:
            return False
    return pending is None


def capture(root,folder,corpus):
    check(f.a.c.digest(previous.DEST)==LOCK)
    previous_stamp,prev=previous.capture(root,folder,corpus)
    check(previous_stamp==json.loads(previous.DEST.read_bytes()))
    plan=f.plans(root)
    data=previous.previous.archive(corpus)
    create=factory(data.values())
    sets,checks={},{}
    known=set()
    for name in (*QWEN,HUMAN,BATCH,*NEW):
        stats=Counter()
        if name in NEW:
            reader=factory(rows for key,rows in data.items() if key!=name)
            keys,items=BATCH,data[name]
        else:
            reader=create
            keys,items=name,f.inputs(root,name)
        if name in QWEN:
            known.update(f.project(name,r)[0] for r in items)
        with patch.object(old,'Reference',reader),patch.object(old,'ARMS',ARMS),patch.object(old,'episode',episode):
            answers=[old.forecast(keys,rec,plan,stats) for rec in items]
        for (steps,_),(comparison,_) in zip(answers,prev[name],strict=True):
            for v,w in zip(steps,comparison,strict=True):
                check(v[:2]==tuple(w[BASE.index(k)] for k in ARMS[:2]))
        sets[name]=answers
        checks[name]=dict(n=len(items),digest=p.digest(answers),stats=stats)
    with patch.object(p,'FieldEvidence',create),patch.object(p,'ARMS',ARMS),patch.object(p,'prior',prior):
        for name in p.PINS:
            batch=[p.independent(json.loads(r),plan,known) for r in p.records(folder,name,'record')]
            for v,w in zip(batch,prev[name],strict=True):
                check(v[:-1]==w[:-1] and v[-1][:2]==tuple(w[-1][BASE.index(k)] for k in ARMS[:2]))
                check(v[4] or v[-1]==(UNKNOWN,)*len(ARMS))
            checks[name]=dict(n=len(batch),digest=p.digest([r[-1] for r in batch]))
            sets[name]=batch
    files=(Path(__file__),Path(previous.__file__),HERE/'PLAN276.md',
           f.a.LAB/'phase_order_revision_scope.py')
    return dict(pins={x.name:f.a.c.digest(x) for x in files},prior=LOCK,
                results=checks,arms=list(ARMS),phase=None,corporate=None,delivery=None),sets


if __name__=='__main__':
    check(len(sys.argv)==4 or sys.argv[4:]==['--write'])
    print(verify_or_write(DEST,capture(*map(Path,sys.argv[1:4]))[0],len(sys.argv)==5))
