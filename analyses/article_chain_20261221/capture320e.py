"""Passive per-key reconstruction with causal predecessor links."""
from collections import Counter
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture320d as d
from capture320d import cap, check, c, digest, r, a, Call, Result
import phase_request_confirmed_predecessor as model

DEST = HERE/'forecasts320e.json'
OLD = '7e1b6174a4430ad68391e88b92422e082c39a57bd9d9b610c8cd657ad08260ec'


def pins():
    check(digest(d.DEST)==OLD)
    return {**d.pins(), **{f.name:digest(f) for f in (HERE/'PLAN320E.md', Path(__file__),
        Path(model.__file__), Path(d.__file__), d.DEST)}}


def segments(data, variant, allow_ties):
    entries, views, groups, _, messages, _ = data
    queue = r.evidence(entries,variant)
    future = next(queue,None)
    state = model.Continuity(allow_ties=allow_ties)
    active = {}
    notes = dict(messages)
    steps = sorted((row for group in groups.values() for row in group),key=lambda row:row[0])
    count = 0
    for (j, at, q, result), (now, site, key) in zip(steps,views,strict=True):
        check((at,q.before)==(now,key))
        while future is not None and future[0]<at:
            state.register(future[1])
            future = next(queue,None)
        pair = state.issue(at,site,key,q.token)
        if pair:
            auth, reply = pair
            check(key not in active and auth.before in active)
            previous = active.pop(auth.before)
            check(previous[-1][1] <= auth.stamp < at)
            request = Call(auth.token,auth.before,'POST',q.service,c.model.OPEN)
            response = Result(auth.token,key,200,False)
            previous.append((-1,auth.stamp,request,(response,True,None,True)))
            notes[auth.token] = a.ctrl.Note(*reply)
            active[key] = previous
            count += 1
        active.setdefault(key,[]).append((j,at,q,result))
    return active.values(), notes, count


def evaluate(data, variant, ties, setup, table):
    _, views, _, sub, _, change = data
    chains, messages, count = segments(data,variant,ties)
    answers = {s:[None]*len(views) for s in r.b.START}
    for rows in chains:
        # Each insertion precedes only the first visible action on a new key.
        # Each old output is scored at its original position.
        stream = tuple(d.history(rows,None,messages,change))
        state = r.replay(stream,sub,setup,table)
        for start, predictions in state.items():
            for j, _, q, _ in rows:
                if j<0:
                    continue
                row = predictions[q.token]
                check(answers[start][j] is None)
                answers[start][j] = (row[0], row[2], row[-1])
    return count,{s:c.prev.packed(v) for s,v in answers.items()}


def run(root):
    origin = pins()
    setup = cap.base.f.model()
    table = json.loads(a.old.c.MODEL.read_bytes())['tables']['kind']
    prior = json.loads(d.DEST.read_bytes())['results']
    results = []
    total = Counter()
    for i, (rec, old) in enumerate(zip(cap.a.ARCH.m.source(root),prior,strict=True)):
        data = d.inputs(d.masked(rec),i)
        preds = {}
        for order in ('strict','ties'):
            for variant in ('both','late25','late100','late250','wrong'):
                n, values = evaluate(data,variant,order=='ties',setup,table)
                if variant in ('wrong','late250'):
                    check(n==0 and values==old['auth'])
                total[order+'/'+variant]+=n
                preds[order+'/'+variant]=values
        results.append(preds)
    check(pins()==origin)
    return dict(pins=origin,linked=total,results=results,columns=['base','widen','combined'])


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
