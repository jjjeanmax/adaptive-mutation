"""Post hoc timing audit of held-out misses while the telemetry channel was available."""
from collections import Counter
import gzip
import json

from workflow_queue_admission.independent_check import audit_physical_births
from .fit import CODES,HERE,examples
from .score import phase


def audit():
    result={c:Counter() for c in CODES}
    for path in sorted((HERE/'measured'/'TEST').glob('*.gz')):
        with gzip.open(path,'rb') as f:
            data=json.load(f)
        _,_,service=audit_physical_births(data)
        outcomes={(actor,t):(a,b) for _,actor,mode,t,_,a,b,*_ in data['events'] if mode=='fit'}
        for actor,t,c,_,label,_ in examples(data):
            if phase(t)=='silence' or label!=1 or outcomes[actor,t][CODES.index(c)]:
                continue
            callers=[r for r in data['calls'] if r[0]==actor and r[1]==c and r[2]==3 and r[5]<=t<r[6]]
            intervals={(start,end) for r in callers for start,end in service[actor,c] if r[5]<=start<end<=r[6]}
            key='ambiguous_correspondence'
            if len(intervals)==1:
                start,end=intervals.pop()
                if t<start:
                    key='prior_to_queue_admission'
                elif t>=end:
                    key='after_queue_completion'
                else:
                    delivered=[p[4] for p in data['reads'] if p[1]==actor and any(
                        cc==c and pf[4]==3 and pf[5]==start for cc,token,depth,pf in p[-1])]
                    key=('prior_to_first_packet_arrival' if delivered and min(delivered)>=t
                         else 'still_unresolved')
            result[c][key]+=1
    return result


if __name__=='__main__':
    print(json.dumps(audit(),sort_keys=True))
