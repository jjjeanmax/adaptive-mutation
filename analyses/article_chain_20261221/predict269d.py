"""Prediction-only replay. No phase labels or task contents are written."""
from pathlib import Path
from hashlib import sha256
import sys

from predict269a import (src, prev, fit, view, check, HERE, aux, record, verify_or_write)
from phase_order_reply_set import RobustHistory

DEST=HERE/'forecasts269d.json'
ARMS=('full','odd','lost')


def estimate(plan,sequence,lexicon,model):
    if plan is None:
        return [[(None,0)]*3 for _ in sequence]
    readers=[RobustHistory(lexicon,model) for _ in ARMS]
    calls=prev.causal(plan,((name,args) for name,args,_ in sequence))
    answers=[]
    for j,(row,(_,_,reply)) in enumerate(zip(calls,sequence,strict=True),1):
        answers.append([r.begin(j,row) for r in readers])
        for r,v in zip(readers,(reply,None if j%2 else reply,None),strict=True):
            r.close(j,v)
    return answers


def forecast(folder,external):
    _,index,models=fit(folder,src.templates(folder))
    plans=aux.plans(external)
    pool=src.templates(folder)
    res,stamp={},{}
    for name in (*prev.SPLITS,*aux.QWEN):
        ordinary=name in prev.SPLITS
        rows=src.archive(folder,name) if ordinary else aux.inputs(external,name)
        res[name]=[]
        h=sha256()
        for i,r in enumerate(rows):
            if ordinary:
                plan=pool[r['agent'],r['task']]
            else:
                plan=tuple(x for x,_ in plans.get(r['user_task'],())) or None
            values=estimate(plan,view(r),index,models[2])
            res[name].append(values)
            record(h,[i,values])
        stamp[name]=dict(n=len(res[name]),steps=sum(map(len,res[name])),sha256=h.hexdigest())
    files=(Path(__file__),HERE/'PLAN269D.md',HERE/'forecasts269a.json',HERE/'predict269a.py',
           src.LAB/'phase_order_prior_reply.py',src.LAB/'phase_order_reply_set.py')
    return dict(pins={p.name:aux.a.c.digest(p) for p in files},values=stamp,
                arms=list(ARMS),corporate=None,phase=None),res


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,forecast(*map(Path,sys.argv[1:3]))[0],len(sys.argv)==4))
