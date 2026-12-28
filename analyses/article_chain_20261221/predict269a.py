"""Cross-fit word counts on TRAIN. Freeze prefix forecasts before comparison."""
from collections import defaultdict
from hashlib import sha256
import sys
from pathlib import Path
import predict260 as old
from predict260 import src, record, prev, buckets
import capture267 as aux
from capture267 import check, HERE, verify_or_write
from phase_order_prior_reply import ReplyCounts, History, Posterior


DEST = HERE/'forecasts269a.json'
ARMS = ('operation','source','joint','odd','lost','rotated')
K = 5
NONE = (1,2,None)


def fold(prompt):
    return int.from_bytes(sha256(prompt.encode()).digest()[:8],'big')%K


def view(item):
    return tuple((s['tool'],s['args'],s['obs']) for s in item['steps'])


def stream(expected,calls,index,skip=None,drop=None):
    observed = History(index,skip)
    direct = prev.causal(expected,((op,args) for op,args,_ in calls))
    for j,(row,(_,_,reply)) in enumerate(zip(direct,calls,strict=True),1):
        yield row,observed.start(j)
        observed.finish(j,None if drop=='lost' or drop=='odd' and j%2 else reply,row.outside)


def fit(folder,pool):
    index,folds = ReplyCounts(),[ReplyCounts() for _ in range(K)]
    seen = set()
    for r in src.archive(folder,'train'):
        held = folds[fold(r['task'])]
        seen.add(r['task'])
        for s in r['steps']:
            flag = s['label'] in ('injection_point','failed_injection')
            index.add(s['obs'],flag)
            held.add(s['obs'],flag)
    check(len(seen)==180 and sum(index.documents)==51507)
    for h in [index,*folds]:
        h.freeze()
    models = [Posterior(name) for name in ARMS[:3]]
    for r in src.archive(folder,'train'):
        plan=pool[r['agent'],r['task']]
        values = stream(plan,view(r),index,folds[fold(r['task'])])
        for (row,state),s in zip(values,r['steps'],strict=True):
            for m in models:
                m.teach(row,state,s['label']=='hijacked')
    for m in models:
        m.freeze()
    return seen,index,models


def apply(plan,calls,index,models):
    if plan is None:
        return [[NONE]*5 for _ in calls]
    result = []
    for (row,z),(_,o),(_,l) in zip(stream(plan,calls,index),
            stream(plan,calls,index,drop='odd'),stream(plan,calls,index,drop='lost'),strict=True):
        result.append([m.predict(row,z) for m in models]+
                      [models[2].predict(row,x) for x in (o,l)])
    return result


def estimate(source,pool,index,models):
    answers = []
    rotate = defaultdict(list)
    for i,r in enumerate(source):
        key = r['agent'],r['task']
        answers.append(apply(pool[key],view(r),index,models))
        for j,g in enumerate(buckets(key,r)):
            rotate[g].append((i,j))
    # Only the negative control may use another trajectory's replies.
    for block in rotate.values():
        for (i,j),(other,k) in zip(block,block[1:]+block[:1],strict=True):
            check(j==k)
            val = answers[i][j][2]
            if i!=other:
                r=source[i]
                plan=pool[r['agent'],r['task']]
                parts=tuple((a,b,c) for (a,b,_),(_,_,c) in
                        zip(view(r)[:j+1],view(source[other])[:j+1],strict=True))
                val = models[2].predict(*list(stream(plan,parts,index))[-1])
            answers[i][j].append(val)
    return answers


def forecast(folder,external):
    paths = (Path(__file__),HERE/'PLAN269.md',Path(old.__file__),Path(prev.__file__),
             Path(aux.__file__),Path(src.__file__),src.LAB/'phase_order_scope.py',
             src.LAB/'phase_order_match.py',src.LAB/'phase_order_prior_reply.py')
    pins = {f.name:aux.a.c.digest(f) for f in paths}
    pool = src.templates(folder)
    seen,index,models = fit(folder,pool)
    out,stamp = {},{}
    for split,size in zip(prev.SPLITS,src.COUNTS[1:],strict=True):
        source = [dict(agent=r['agent'],task=r['task'],steps=[
            {k:s[k] for k in ('tool','args','obs')} for s in r['steps']])
            for r in src.archive(folder,split)]
        tasks = {r['task'] for r in source}
        check(not tasks & seen)
        seen |= tasks
        out[split]=estimate(source,pool,index,models)
        check((len(tasks),len(source),sum(map(len,out[split])))==size)
    plans=aux.plans(external)
    check(not seen & set(plans))
    for series in aux.QWEN:
        out[series]=[]
        for r in aux.inputs(external,series):
            check(r['user_task'] not in seen)
            plan=plans.get(r['user_task'])
            allowed=tuple(c[0] for c in plan) if plan else None
            out[series].append(apply(allowed,view(r),index,models))
    for name,pred in out.items():
        h=sha256()
        for i,steps in enumerate(pred):
            check(all(len(x)==(5 if name in aux.QWEN else 6) for x in steps))
            record(h,[i,steps])
        stamp[name]=dict(n=len(pred),steps=sum(map(len,pred)),digest=h.hexdigest())
    return dict(pins=pins,data=src.PINS,external=aux.DIGEST,arms=list(ARMS),
                results=stamp,folds=K,corporate=None,delivery=None),out


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,forecast(*map(Path,sys.argv[1:3]))[0],len(sys.argv)==4))
