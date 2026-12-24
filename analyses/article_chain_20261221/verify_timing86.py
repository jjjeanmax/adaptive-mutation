"""Regression only. Reattach historical LOCAL replay durations, never claim actual receipts."""
from collections import Counter
import json
from pathlib import Path
import sys
from verify_blind84 import (HERE,P,GRID,MODELS,CUT,convert,reference,digest,pack,parse,predict,
                            runs,check)
from phase_replay.blind_timing import score,fingerprint
from phase_replay.order_fit import write


def verify(root):
    archive = runs(root,'r06')
    log = {m:dict(json.loads((P/file).read_bytes())['runs']) for m,file in
           [('ordered','delivery_trace.json'),('background','background_trace.json')]}
    original = json.loads((HERE/'cadence85_result.json').read_bytes())
    totals = {m:Counter() for m in MODELS}
    for n,r in enumerate(archive):
        ids = dict(session=digest(str(n).encode())[:16],task='aggregate000')
        obs = b''.join(convert(r,ids))
        plan = pack(dict(version='blind-windows/1',models=MODELS,
                         tasks=[dict(ids,windows=len(GRID))],observation_sha256=digest(obs)))
        label = reference(r,ids)
        answer = predict(plan,digest(plan),obs)
        records = []
        for model in MODELS:
            arrival = 0
            samples = log[model][r['run_id']]
            for row,(lag,call) in zip(parse(answer)['rows'],samples,strict=True):
                i = row['window']
                choices = row['answers'][model]['possible']
                check((choices[0] if len(choices)==1 else 6)==call,'changed prediction')
                arrival = max(i*CUT,arrival)+lag
                records.append(dict(ids,model=model,window=i,received_ns=arrival,error_ns=0,
                                    decision_sha256=fingerprint(row,model)))
        batch = pack(dict(version='phase-delivery/1',mode='retrospective',
                          plan_sha256=digest(plan),results_sha256=digest(answer),records=records))
        report = score(plan,digest(plan),answer,digest(answer),label,digest(label),batch,digest(batch))
        check(report['mode']=='retrospective','provenance')
        for name,res in report['results'].items():
            check(res['timely_lower']==res['timely_upper'],'clock bounds')
            totals[name].update({k:res[k] for k in ('missing','censored','transition_lower',
                                'paired_lower','changes','no_reference','no_reference_ns')})
            totals[name].update({k:sum(res[k]) for k in ('denominators','timely_lower','excluded','ambiguous')})
    for name,total in totals.items():
        phase = original[name]['base']
        changes = original[name]['0']['base']
        check([total[k] for k in ('denominators','timely_lower','excluded','ambiguous')]==
              [phase[k] for k in ('n','timely','excluded','ambiguous')],'windows')
        check([total[k] for k in ('changes','transition_lower','paired_lower')]==
              [changes[k] for k in ('total','hit','paired')],'changes')
    return dict(mode='retrospective',runs=len(archive),results=totals)


if __name__=='__main__':
    data = verify(Path(sys.argv[1]))
    dest = HERE/'verify_timing86.json'
    if sys.argv[2:]==['--write']:
        write(dest,data)
    else:
        check(data==json.loads(dest.read_bytes()),'timing regression')
    print(data)
