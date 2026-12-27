"""Exploratory test of exact training support. Earlier forecasts stay sealed."""
from collections import Counter
import json
from pathlib import Path
import sys
from unittest.mock import patch

import score246 as s
import test_control246 as numeric
from score246 import HERE, a, ARMS, MODES, check, verify_or_write, cap, reference, groups
import phase_request_training_support as guard
from phase_request_handler_history import signature
from phase_request_two_lines import winner,apply

OUT = HERE/'support246.json'


def control(support):
    original = numeric.q.prediction
    model = json.loads(cap.p.MODEL.read_bytes())
    totals = Counter()
    leaves = Counter()
    vectors = set()
    calls = []

    def observe(base,scope,stamp,batch,events,tables,conflict):
        values = original(base,scope,stamp,batch,events,tables,conflict)
        call, = batch
        x = signature(base.past,call.method,call.service,call.kind)
        mask = values[0][0]
        node = 0
        while model['phase'][node][0]>=0:
            f,cut,left,right = model['phase'][node]
            node = left if 2*x[f]<=cut else right
        check(apply(winner(model['phase'][node][1:]),model['threshold'])==mask)
        guarded = support.answer(mask,base.past,base.last,stamp,call.method,call.service,call.kind)
        calls.append((mask,x,node,guarded,call.token))
        return values

    with patch.object(numeric.q,'prediction',observe):
        expected = numeric.cycles()
    # Same complete factorial design as test_control246.cycles, count final reads only.
    j = 0
    for previous,length,width in numeric.product(range(1,9),range(1,6),range(1,4)):
        j += previous*length+5
        for offset,(mask,x,node,guarded,token) in enumerate(calls[j-5:j]):
            check(int(token)==previous*(1+length)+2+offset)
            vectors.add(x)
            leaves[f'{node}/{mask}']+=1
            totals.update(n=1,seen=int(x in support.vectors),correct=int(guarded==1),
                          excluded=int(not guarded&1),unknown=int(guarded==63))
            totals[f'old_{mask}']+=1
    check(j==len(calls) and totals['n']==expected['n']==600)
    check(all(totals[f'old_{k}']==expected[f'base_{k}'] for k in (1,8,32)))
    return dict(counts=totals,distinct=len(vectors),leaves=leaves)


def predict(sealed,rec,i,mode,support):
    replay = cap.replay
    seats,batches = replay.inputs(rec,i,mode)
    state = replay.FixedSession(seats,cap.local.h.model(),(object(),object()),2)
    old = cap.unpack(sealed['records'][f'r08b/{i}/{mode}'])
    out = []
    for events,owners,close in batches:
        issue = events[-1]
        answers = replay.direct(state,events,owners)
        for q,k,answer in zip(issue['calls'],owners,answers,strict=True):
            check(answer.index==k and answer.main==old[len(out)][0])
            hist = state.histories[k]
            result = support.answer(answer.main,hist.past,hist.last,issue['at'],
                                    q['method'],q['service'],q['kind'])
            check(result in (63,answer.main))
            out.append((answer.main,result))
        check(state.close(close))
    check(len(out)==len(old))
    return out


def evaluate(folder,root):
    sealed = s.sealed()
    phase,_,_ = cap.p.samples(folder)
    support = guard.TrainingSupport(x for x,q in phase)
    result = {}
    for mode in MODES:
        counts = Counter()
        for i,rec in enumerate(a.ARCH.m.source(root)):
            rows = predict(sealed,rec,i,mode,support)
            refs = reference(rec)
            pairs,_ = groups(refs)
            for (base,est),r in zip(rows,refs,strict=True):
                bit = 1<<r[3]
                counts.update(n=1,base=int(base==bit),guard=int(est==bit),
                              old_errors=int(not base&bit),new_errors=int(not est&bit),
                              changed=int(est!=base))
                if base==bit and est!=base:
                    counts[f'lost_q{r[3]}']+=1
            for q,left,right,_ in pairs:
                counts.update(pairs=1,correct=int(rows[left][1]==1 and rows[right][1]==1<<q))
        check(counts['n']==6088 and counts['pairs']==524)
        result[mode]=counts
    files=(Path(__file__),Path(guard.__file__),cap.p.MODEL,Path(cap.p.__file__),
           Path(numeric.__file__),Path(numeric.q.__file__))
    return dict(seal=s.LOCK,pins={p.name:a.c.digest(p) for p in files},vectors=len(support.vectors),
                r08b=result,numeric=control(support),delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,evaluate(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
