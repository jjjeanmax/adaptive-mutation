"""Cross-source task deviations: freeze scores without current responses or test labels."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from unittest.mock import patch

from threadpoolctl import threadpool_limits
import predict270c as v
from predict270c import aux, verify_or_write, HERE, check, src, view, NONE, record
from phase_order_relations import Relations, terms
from phase_order_contract import compare, FLAG, UNKNOWN

DEST = HERE/'forecasts271b.json'
PREVIOUS = '1ebdb51e56c0df482452ffd47a8bf0c22b3c5616aba891a179e5bcacef2e7ed2'
ARMS = ('lexical','removed','supported','structure','relations','lost','common')
EXTRA = ('target','agreed','plan_only')
REMOVED = ('reply:','older:','not-in-task:')


def stream(task,plan,calls):
    reader = Relations(task,plan)
    scope = v.prev.prev.causal(plan,((tool,args) for tool,args,_ in calls))
    for j,(row,(tool,args,reply)) in enumerate(zip(scope,calls,strict=True),1):
        yield reader.begin(j,tool,args,row)
        reader.close(j,reply)


def binary(flag):
    return NONE if flag is None else (int(flag),1,flag)


def consistency(plan,tool,args,estimate):
    signal = compare(plan,tool,args)[2]
    base = None if signal==UNKNOWN else signal==FLAG
    # Compare one-sided permission evidence for the action type. Do not equate
    # unknown or conflicting sources with a confirmed normal operation.
    coarse = None if plan is None or signal==UNKNOWN else tool not in {x[0] for x in plan}
    return binary(base),binary(base if base is estimate[2] else None),binary(coarse)


def batch(source,orders,models,known,plans):
    prior,(plain,relative) = models
    lex,clf = prior
    features = [[],[],[]]
    for item,plan in zip(source,orders,strict=True):
        if plan is None:
            continue
        calls = view(item)
        for (_,l),(a,b) in zip(v.stream(item['task'],plan,calls),
                               stream(item['task'],plan,calls),strict=True):
            for dest,part in zip(features,(l,a,b)):
                dest.append(sorted(part))
    old,one,two = features
    matrix = lex.transform(old)
    full = clf.predict_proba(matrix)[:,1]
    # Remove just these three categories from the same fitted linear score.
    weights = clf.coef_[0].copy()
    keep = weights.copy()
    for name,i in lex.vocabulary_.items():
        if name.startswith(REMOVED):
            keep[i] = 0
    contrib = matrix @ (weights-keep)
    reduced = clf.intercept_[0]+matrix @ keep
    check(v.np.allclose(reduced+contrib,clf.decision_function(matrix),atol=1e-10,rtol=0))
    reduced_p = 1/(1+v.np.exp(-reduced))
    values = iter(zip(map(v.decision,full),map(v.decision,reduced_p),v.batch(plain,one),
                      v.batch(relative,two),contrib,strict=True))
    output,debug = [],[]
    for item,plan in zip(source,orders,strict=True):
        steps,details = [],[]
        for j,(tool,args,_) in enumerate(view(item)):
            seen = tool in known
            if plan is None:
                choices = [NONE]*6
                shift = None
            else:
                x,y,a,b,delta = next(values)
                choices = [x,y,x if seen else NONE,a,b,NONE if j else b]
                shift = round(float(delta)*10**9)
            choices.append(binary(not bool(set(terms(item['task'])) & set(terms(args)))))
            if plans is not None:
                choices += consistency(plans.get(item['task']),tool,args,choices[4])
            details.append((seen,shift))
            steps.append(choices)
        output.append(steps)
        debug.append(details)
    check(next(values,None) is None)
    return output,debug


def stamp(answers):
    h = sha256()
    for i,steps in enumerate(answers):
        record(h,[i,steps])
    return dict(n=len(answers),steps=sum(map(len,answers)),digest=h.hexdigest())


def forecast(folder,external):
    check(aux.a.c.digest(v.DEST)==PREVIOUS)
    earlier=json.loads(v.DEST.read_bytes())
    files=(HERE/'PLAN271.md',Path(__file__),Path(v.__file__),v.DEST,
           src.LAB/'phase_order_contract.py',src.LAB/'phase_order_relations.py')
    pins={f.name:aux.a.c.digest(f) for f in files}
    pool=src.templates(folder)
    known={s['tool'] for item in src.archive(folder,'train') for s in item['steps']}
    check(v.sklearn.__version__==earlier['sklearn'])
    with threadpool_limits(limits=1):
        seen,prior=v.fit(folder,pool,1)
        with patch.object(v,'stream',stream):
            plain=v.fit(folder,pool,0)[1]
            rel=v.fit(folder,pool,1)[1]
        models=prior,(plain,rel)
        plans=aux.plans(external)
        answers,meta,summary={},{},{}
        for name in (*v.SPLITS,*aux.QWEN):
            transfer=name in aux.QWEN
            if transfer:
                source=[v.project(r,r['user_task'],name) for r in aux.inputs(external,name)]
                orders=[tuple(op for op,_ in plans.get(r['task'],())) or None for r in source]
            else:
                source=[v.project(r,r['task'],r['agent']) for r in src.archive(folder,name)]
                orders=[pool[r['agent'],r['task']] for r in source]
            tasks={r['task'] for r in source}
            check(not seen & tasks)
            if not transfer:
                seen |= tasks
            ans,diagnostics=batch(source,orders,models,known,plans if transfer else None)
            answers[name]=ans
            meta[name]=diagnostics
            summary[name]=dict(output=stamp(ans),details=stamp(diagnostics))
            check(len(ans)==earlier['results'][name]['n'])
    return dict(pins=pins,data=src.PINS,external=aux.DIGEST,results=summary,
                vocab=[len(m[0].vocabulary_) for m in (prior,plain,rel)],prior=PREVIOUS,
                arms=ARMS,extra=EXTRA,phase=None,delivery=None,corporate=None),answers,meta


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,forecast(*map(Path,sys.argv[1:3]))[0],len(sys.argv)==4))
