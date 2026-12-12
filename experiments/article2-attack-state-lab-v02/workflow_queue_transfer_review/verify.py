"""Recount fresh transfer outputs without importing either estimator or the primary scorer."""
from bisect import bisect_left
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
import math
from pathlib import Path


HERE = Path(__file__).resolve().parent


def verify(qpc=False):
    measured=HERE/('measured_qpc' if qpc else 'measured')
    reference=json.loads((measured/'result.json').read_bytes())
    reg_bytes=(HERE/('qpc-capture-registration.json' if qpc else 'registration.json')).read_bytes()
    reg=json.loads(reg_bytes)
    if any(sha256((HERE.parent/p).read_bytes()).hexdigest()!=h for p,h in reg['files'].items()):
        raise ValueError('registered implementation changed')
    frozen=json.loads((HERE.parent/'workflow_queue_admission_fit/frozen.json').read_bytes())
    cm=defaultdict(Counter)
    false_sessions=Counter()
    receipts=0
    for name,pin in reference['input_sha256'].items():
        file=measured/name
        if sha256(file.read_bytes()).hexdigest()!=pin: raise ValueError('changed component')
        with gzip.open(file,'rt',encoding='utf-8') as f: g=json.load(f)
        input_times=[r[1] for r in g['source_reads']]
        seen_positive=set()
        for arrival,model,tick,issue,row in g['external']:
            ix=bisect_left(input_times,tick)-1
            packet=g['source_reads'][ix] if ix>=0 else None
            fresh=packet is not None and tick-packet[0]<=18_000_000
            for c in ('A','B'):
                items=[] if not fresh else [x for x in packet[3] if x[0]==c]
                if model=='rule':
                    point=int(any(x[3][4]==3 for x in items))
                else:
                    rem=Counter(min(x[2],4) for x in items)
                    initial=Counter(min(x[3][4],4) for x in items)
                    features=[int(fresh),0]+[min(counts[j],2) for counts in (rem,initial) for j in (1,2,3,4)]
                    h=frozen['heads'][c]
                    z=(h['intercept']+sum(w*(v-m)/s for w,v,m,s in zip(h['weights'],features,h['mean'],h['scale'])))/h['temperature']
                    p=1/(1+math.exp(-z))
                    point=int(p>=h['threshold'])
                    if abs(p-row['probability'][c])>1e-12: raise ValueError('probability mismatch')
                if point!=row['point'][c]: raise ValueError('receiver point mismatch')
                targets=[x for x in g['calls'] if x[1]==c and x[2]==3]
                positive=any(x[5]<=tick<x[6] for x in targets)
                ambiguous=not positive and any(x[4]<=tick<x[7] for x in targets)
                outcome='unknown' if ambiguous else {(True,1):'TP',(False,0):'TN',(True,0):'FN',(False,1):'FP'}[positive,point]
                cm[model,c][outcome]+=1
                if point and not targets: seen_positive.add((model,c))
                receipts+=1
        false_sessions.update(seen_positive)
    for (model,c),counts in cm.items():
        full=reference['confusion'][f'{model}/{c}/all']
        if any(full[k]!=counts[k] for k in full) or false_sessions[model,c]!=reference['session_false_alarm'][f'{model}/{c}']['false_alarms']:
            raise ValueError('primary results differ')
    if receipts!=96*76*4: raise ValueError('incomplete independent validation')
    return {'paired_ticks_per_estimator':receipts//4,'binary_outputs_reproduced':receipts,'probabilities_reproduced':receipts//2}


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--qpc',action='store_true')
    print(json.dumps(verify(parser.parse_args().qpc)))
