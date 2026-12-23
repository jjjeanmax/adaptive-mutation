"""Cross-check Claude's 04d5bfe on copies. No communication with any host."""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys


def require(ok):
    if not ok:
        raise ValueError('Expected the 04d5bfe checks or the registered fixture')


def claims_supported(journals):
    # The joint measurement needs the service even when its entire log
    # disappears. Do not equate aggregate count equality with id equality.
    need=Counter(r['request_id'] for k,log in journals.items() if k.startswith('meter-')
                 for r in log if r['event'] in ('request','request_outside_window') and r['status']=='ok')
    actual=Counter(r['request_id'] for k,log in journals.items() if k.startswith('service-')
                   for r in log if r['event']=='answer')
    return bool(need) and all(count==1 and actual[k]==1 for k,count in need.items())


def review(root):
    for name,pin in [('evaluate_v3.py','1005da8e8583e76436f41b0ca4b0ec73bce0f5ce40184895113643cf4e10359b'),
                     ('stand_common_v3.py','278c918a3d8c387ccbdb6fca2832fdae7f55ee86732a3f57a2f31b9288771596')]:
        require(sha256((root/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()==pin)
    sys.path.insert(0,str(root))
    import evaluate_v3 as evaluator

    base=root/'controls_run_v3'
    sizes={'controls-3500':503,'wire56-3300':68,'sends-3500':144}
    for case in (*sizes,'tamper/a','tamper/b','tamper/c1','tamper/c2','tamper/d'):
        logs,_=evaluator.load_dir(base/case)
        result=evaluator.evaluate_journals(logs)
        expected=json.loads((base/case/'evaluation.json').read_bytes())
        require(all(expected[k]==v for k,v in result.items()))
        require(result['integrity']['accepted']==(case in sizes))
        if case in sizes:
            require(claims_supported(logs))
            require(result['context']['service_answers_matching_meter_ids']==sizes[case])
            require(all(r['overlap']['ready_before_opens'] for r in result['pairs']))
            print(case, sizes[case], len(result['pairs']))
    original,_=evaluator.load_dir(base/'wire56-3300')
    for fault in ('negative','backward','absent','duplicate'):
        logs=deepcopy(original)
        row,=[r for k in logs if k.startswith('meter-') for r in logs[k] if r['seq']==49]
        require(row['planned'] and row['req_seq']==24)
        if fault=='negative':
            row['wall_utc_ns']=-1
        elif fault=='backward':
            row['answered_perf_ns']=row['perf_ns']+1
            row['latency_ns']=row['answered_perf_ns']-row['sent_perf_ns']
        elif fault=='absent':
            logs.pop(next(k for k in logs if k.startswith('service-')))
        else:
            service=next(v for k,v in logs.items() if k.startswith('service-'))
            service.append(deepcopy(next(r for r in service if r['event']=='answer')))
            require(not claims_supported(logs))
            continue
        result=evaluator.evaluate_journals(logs)
        accepted=result['integrity']['accepted']
        outcome=result['pairs'][0]['pair_outcome']
        qualified=accepted and claims_supported(logs)
        print(fault,accepted,outcome,qualified)
        require(not qualified)
        if fault=='absent':
            require(accepted and outcome=='success' and result['context']['meter_ids_without_service_answer']==68)
        else:
            require(not accepted and outcome=='unknown')


if __name__=='__main__':
    review(Path(sys.argv[1]).resolve(strict=True))
