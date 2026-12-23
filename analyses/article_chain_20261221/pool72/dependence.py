"""Post hoc comparison. The timestamp is for the original observations only."""
from collections import Counter
import gzip
import json
from pathlib import Path
import sys
import limits72 as l
import capture72
from check_answers import _operation
from workflow_phase_review.task_acceptance import qualify
from workflow_phase_review.task_pool_usage import allocation, amendment
from workflow_phase_review.task_source_agreement import compatible, SINGLE, SHARED, UNRESTRICTED

ROOT=Path(__file__).resolve().parent


def classify(pair,i,event,policy):
    p=pair[i]
    tick=event['receipt']
    if p['fixed'] and not p['tied']:
        who=p['queue'][0]
    else:
        scope=dict(at=tick,max_age=l.LIMIT)
        readings=dict(
            receipt=qualify(p['attempt'],p['eligible'],p['receipts'],**scope),
            charge=allocation(p['attempt'],[z['attempt'] for z in pair],[z['size'] for z in pair],
                              p['eligible'],p['pool'],**scope),
            revision=amendment(p['attempt'],p['queue'],p['change'],**scope))
        who=compatible(p['eligible'],readings,policy,at=tick).unit
    candidates=_operation(p,event,tick)
    return (candidates|{'q0'} if who is None else
            {'q0'} if who==p['destination'] else candidates)


def score(mode):
    base=ROOT/mode
    plan=json.loads(gzip.decompress((base/'plan.json.gz').read_bytes()))
    predicted=[]
    with gzip.open(base/'observed.jsonl.gz','rb') as f:
        for i,line in enumerate(f):
            data=json.loads(line)
            lane=plan['rolls'][i][0]
            args=(data['input'],lane,data['updates'][lane])
            # No plan fields, reference outcome, peer decision or fault enter classify.
            predicted.append({tag:classify(*args,model) for tag,model in
                             [('single',SINGLE),('shared',SHARED),('any',UNRESTRICTED)]})
    truth=list(l.load(mode))
    l.ensure(len(predicted)==len(truth))
    totals={}
    for i,(before,ref) in enumerate(zip(predicted,truth)):
        l.ensure(ref['id']==i)
        if not ref['fixed']:
            l.ensure(before['single']==set(ref['answers']['quorum']))
            l.ensure(len(before['any'])>1)
        for tag,answers in before.items():
            for case in ('all','fixed' if ref['fixed'] else 'free',ref['label'],ref['cond']):
                h=totals.setdefault(tag,{}).setdefault(case,Counter())
                h.update(dict(n=1,correct=int(answers=={ref['label']}),
                              ambiguous=int(len(answers)>1),excluded=int(ref['label'] not in answers)))
    return totals


if __name__=='__main__':
    data={m:score(m) for m in ['smoke','full']}
    dst=ROOT/'dependence.json'
    if sys.argv[1:]==['--record']:
        with dst.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    l.ensure(data==json.loads(dst.read_bytes()))
    for k,g in data['full'].items():
        print(k,g['all'],g['free'])
