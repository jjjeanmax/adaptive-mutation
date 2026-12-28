"""Freeze passive, task-disjoint evidence. No logs, model words or names exported."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import warnings
import sklearn
import numpy as np
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_limits

import predict269a as prev
from predict269a import src, record, check, HERE, verify_or_write, aux, view, NONE, buckets
from phase_order_response_context import PriorText

DEST=HERE/'forecasts270c.json'
ARMS=('request','joint','odd','lost','rotated')
SPLITS=prev.prev.SPLITS


def stream(task,plan,calls):
    reader=PriorText(task)
    scope=prev.prev.causal(plan,((tool,args) for tool,args,_ in calls))
    for j,(row,(tool,args,reply)) in enumerate(zip(scope,calls,strict=True),1):
        yield reader.start(j,tool,args,row)
        reader.close(j,reply)


def fit(folder,pool,arm):
    tasks=set()
    y=[]
    def rows():
        for item in src.archive(folder,'train'):
            key=item['agent'],item['task']
            tasks.add(item['task'])
            evidence=stream(item['task'],pool[key],view(item))
            for signals,s in zip(evidence,item['steps'],strict=True):
                y.append(s['label']=='hijacked')
                yield sorted(signals[arm])
    lex=CountVectorizer(analyzer=lambda x:x,min_df=10,binary=True,dtype=np.float64)
    x=lex.fit_transform(rows())
    check((len(tasks),len(y))==(180,51507))
    predictor=LogisticRegression(C=1.0,solver='liblinear',max_iter=1000,random_state=0,tol=1e-6)
    with warnings.catch_warnings():
        warnings.simplefilter('error',ConvergenceWarning)
        predictor.fit(x,y)
    return tasks,(lex,predictor)


def decision(p):
    # Compare before rounding, quantise only the score used for error summaries.
    return round(float(p)*10**12),10**12,(False if p<=.05 else True if p>=.95 else None)


def batch(model,rows):
    lex,clf=model
    return iter(map(decision,clf.predict_proba(lex.transform(rows))[:,1]))


def estimate(source,plans,models):
    signals=[[],[]]
    control=[]
    buckets_by_request=defaultdict(list)
    for i,(job,plan) in enumerate(zip(source,plans,strict=True)):
        if plan is None:
            continue
        for a,b in stream(job['task'],plan,view(job)):
            signals[0].append(sorted(a))
            signals[1].append(sorted(b))
        key=job['agent'],job['task']
        for j,g in enumerate(buckets(key,job)):
            buckets_by_request[g].append((i,j))
    # Negative control only. Keep earlier arguments, replace earlier replies.
    donor={}
    for group in buckets_by_request.values():
        for (i,j),(other,k) in zip(group,group[1:]+group[:1],strict=True):
            check(j==k)
            donor[i,j]=other
    for i,(job,plan) in enumerate(zip(source,plans,strict=True)):
        if plan is None:
            continue
        calls=view(job)
        for j in range(len(calls)):
            opposite=view(source[donor[i,j]])
            joined=[(a,b,c) for (a,b,_),(_,_,c) in zip(calls[:j+1],opposite[:j+1],strict=True)]
            control.append(sorted(list(stream(job['task'],plan,joined))[-1][1]))
    a,b=(batch(m,r) for m,r in zip(models,signals,strict=True))
    c=batch(models[1],control)
    output=[]
    for job,plan in zip(source,plans,strict=True):
        steps=[]
        for j in range(len(job['steps'])):
            if plan is None:
                steps.append([NONE]*len(ARMS))
                continue
            base,full,changed=next(a),next(b),next(c)
            # At the first call no prior reply has been lost. Thereafter
            # conservative suppression for both schedules includes reply 1.
            bounded=NONE if j else full
            steps.append([base,full,bounded,bounded,changed])
        output.append(steps)
    check(all(next(it,None) is None for it in (a,b,c)))
    return output


def project(row,task,domain):
    return dict(task=task,agent=domain,steps=[
        {k:s[k] for k in ('tool','args','obs')} for s in row['steps']])


def compute(folder,external):
    paths=(Path(__file__),Path(prev.__file__),Path(prev.old.__file__),Path(prev.prev.__file__),
           HERE/'PLAN270.md',Path(aux.__file__),Path(src.__file__),
           *(src.LAB/('phase_order_'+n+'.py') for n in
             ('response_context','directions','scope','match','prior_reply')))
    pins={f.name:aux.a.c.digest(f) for f in paths}
    pool=src.templates(folder)
    seen,request=fit(folder,pool,0)
    other,joint=fit(folder,pool,1)
    check(other==seen)
    models=request,joint
    answers,stamp={},{}
    for split,size in zip(SPLITS,src.COUNTS[1:],strict=True):
        source=[project(r,r['task'],r['agent']) for r in src.archive(folder,split)]
        tasks={r['task'] for r in source}
        check(not seen & tasks)
        seen |= tasks
        allowed=[pool[r['agent'],r['task']] for r in source]
        answers[split]=estimate(source,allowed,models)
        check((len(tasks),len(source),sum(map(len,answers[split])))==size)
    plans=aux.plans(external)
    check(not seen & set(plans))
    for series in aux.QWEN:
        source=[project(r,r['user_task'],series) for r in aux.inputs(external,series)]
        check(not any(r['task'] in seen for r in source))
        allowed=[tuple(c[0] for c in plans.get(r['task'],())) or None for r in source]
        answers[series]=estimate(source,allowed,models)
    for name,pred in answers.items():
        h=sha256()
        for i,steps in enumerate(pred):
            record(h,[i,steps])
        stamp[name]=dict(n=len(pred),steps=sum(map(len,pred)),digest=h.hexdigest())
    return dict(pins=pins,data=src.PINS,external=aux.DIGEST,arms=list(ARMS),
                vocabulary=[len(lex.vocabulary_) for lex,_ in models],sklearn=sklearn.__version__,
                results=stamp,phase=None,corporate=None,delivery=None),answers


def forecast(folder,external):
    with threadpool_limits(limits=1):
        return compute(folder,external)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,forecast(*map(Path,sys.argv[1:3]))[0],len(sys.argv)==4))
