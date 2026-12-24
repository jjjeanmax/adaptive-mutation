"""Compare condition-level scores to a previous replay of mixed streams, never field labels."""
from collections import Counter
import json
from pathlib import Path
import sys
from verify_blind84 import (HERE,P,GRID,MODELS,CUT,convert,reference,digest,pack,parse,predict,
                            runs,check)
from phase_replay.blind_timing import fingerprint
from phase_replay.order_fit import write
from group_check87 import check_groups,rule,schedule_pin


def verify(root):
    archive = runs(root,'r06')
    log = {m:dict(json.loads((P/file).read_bytes())['runs']) for m,file in
           [('ordered','delivery_trace.json'),('background','background_trace.json')]}
    original = json.loads((HERE/'cadence85_result.json').read_bytes())
    profiles = list(original['ordered']['profiles'])
    keys = [dict(session=digest(str(n).encode())[:16],task='aggregate000') for n in range(len(archive))]
    by_id = {k['session']:r['run_id'] for r,k in zip(archive,keys)}
    groups = pack(dict(version='phase-conditions/1',conditions=profiles,tasks=[
                  dict(k,condition=r['profile'],binding_verified=False) for r,k in zip(archive,keys)]))
    obs = b''.join(line for r,k in zip(archive,keys) for line in convert(r,k))
    plan = pack(dict(version='blind-windows/1',models=MODELS,
                     tasks=[dict(k,windows=len(GRID)) for k in keys],observation_sha256=digest(obs)))
    labels = b''.join(reference(r,k) for r,k in zip(archive,keys))
    answer = predict(plan,digest(plan),obs)
    records,arrivals = [],Counter()
    for row in parse(answer)['rows']:
        i,s = row['window'],row['session']
        for model in MODELS:
            lag,call = log[model][by_id[s]][i-1]
            choices = row['answers'][model]['possible']
            check((choices[0] if len(choices)==1 else 6)==call,'changed prediction')
            arrivals[s,model] = max(i*CUT,arrivals[s,model])+lag
            records.append(dict(session=s,task=row['task'],model=model,window=i,
                                received_ns=arrivals[s,model],error_ns=0,
                                decision_sha256=fingerprint(row,model)))
    batch = pack(dict(version='phase-delivery/1',mode='retrospective',
                      plan_sha256=digest(plan),results_sha256=digest(answer),records=records))
    report = check_groups(plan,digest(plan),answer,digest(answer),labels,digest(labels),batch,
                          digest(batch),groups,digest(groups),schedule_pin(parse(groups)))
    check(report['mode']=='retrospective' and not any(report['all_counts_met'].values())
          and report['receiver_counts_met'] is None,'scope')
    details = report.pop('details')
    report.update(streams=len(keys),windows=details['windows'],first_hits={},counts_only={})
    for model in MODELS:
        counts = {}
        for profile,part in report['conditions'].items():
            baseline = original[model]['profiles'][profile]['base']
            rows = part['models'][model]['classes']
            check(part['unverified_bindings']==part['tasks']==72,'no individual binding')
            for k,ref in [('n','denominators'),('lower','timely'),('upper','timely'),
                          ('ambiguous','ambiguous'),('excluded','excluded')]:
                check([r[k] for r in rows]==baseline[ref],k)
            counts[profile] = [r['q'] for r in rows if
                rule(r['n'],r['lower'],r['upper'],r['excluded'],False)=='met_counts']
            check(counts[profile]==baseline['pass_both'],'counts')
        report['counts_only'][model] = counts
        times = Counter(x['status'] for t in details['tasks'] for x in t['first'][model])
        check(sum(times.values())==original[model]['0']['base']['total'],'changes')
        check(times['within']==original[model]['0']['base']['hit'],'timely changes')
        report['first_hits'][model] = times
    return report


if __name__=='__main__':
    data = verify(Path(sys.argv[1]))
    dest = HERE/'verify_groups87.json'
    if sys.argv[2:]==['--write']:
        write(dest,data)
    else:
        check(data==json.loads(dest.read_bytes()),'condition regression')
    print(data['first_hits'],data['counts_only'])
