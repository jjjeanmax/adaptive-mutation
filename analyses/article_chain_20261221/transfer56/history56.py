"""Post hoc replay only. Never transfer measured latency to a new method."""
from collections import Counter
import gzip
import json
import sys
import audit56
from audit56 import HERE, check, wire
from workflow_phase_review.task_transfer_history import compare


def report():
    rows, _ = audit56.records('full')
    with gzip.open(HERE/'full/observed.jsonl.gz') as f:
        seen = [json.loads(line)['input'] for line in f if b'"answers"' in line]
    stats = {}
    groups = Counter()
    for i in range(600):
        for lane in (0,1):
            first, second = seen[2*i][lane], seen[2*i+1][lane]
            part,fault,_,q,_,old = rows[4*i+2+lane]
            check(part==2)
            result = compare(first,second,exercise=True)
            check(len(compare(first,second)['phases'])>1)
            key = result['phases']
            outcome = 'right' if key==[q] else 'excluded' if q not in key else 'multiple'
            groups[result['reason']]+=1
            for name in ('total',fault,q):
                cell = stats.setdefault(name,Counter())
                cell['n']+=1
                cell[outcome]+=1
                cell['gained']+= int(outcome=='right' and old['both']!=[q])
                cell['lost']+= int(outcome!='right' and old['both']==[q])
    return dict(reason=groups,by_group=stats)


if __name__=='__main__':
    data = report()
    path = HERE/'history.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    check(wire(json.loads(path.read_bytes()))==wire(data))
    print(data['by_group']['total'],data['reason'])
