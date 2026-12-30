"""Independent, retrospective, raw-event check of the ambiguous OC group in R08B.

Uses the truth roles only to check linkage, never to issue a prediction.
"""
from collections import Counter
import itertools
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture322 as a
from score294 import metadata
from hashlib import sha256


def run(root,raw):
    a.check(root.resolve(strict=True).drive.upper()=='G:' and raw.resolve(strict=True).drive.upper()=='G:')
    payload=raw.read_bytes()
    a.check(sha256(payload).hexdigest()==json.loads((HERE/'seal344a.json').read_bytes())['sha256'])
    answer=json.loads(zlib.decompress(payload))['rows'][-12:]
    observed=Counter()
    absent=Counter()
    for i,(rec,(refs,_,_,labels),(name,stored)) in enumerate(zip(
            a.a.ARCH.m.source(root),metadata(root),answer,strict=True)):
        a.check(name=='r08')
        predictions={v[0]:v[1:4] for v in stored}
        a.check(len(predictions)==len(stored))
        messages={}
        calls=[]
        for e in rec['events']:
            if e['source']=='auth':
                a.check(e['request_id'] not in messages)
                messages[e['request_id']]=e
            if a.p.direct(e):
                calls.append(e)
        before={}
        openings={}
        for j,(e,ref) in enumerate(zip(calls,refs,strict=True)):
            who=ref[2]
            prev=before.get(who)
            before[who]=e
            if e['path']=='/session':
                openings.setdefault(who,[]).append(e)
            if not (prev and prev['path']=='/session' and prev['status']==200
                    and e['method']=='GET' and
                    (e['path']=='/items' or e['path'].startswith('/items/'))):
                continue
            a.check(prev['server_session_after_id']==e['server_session_before_id'])
            q=ref[3]
            a.check(q==labels['primary'][j]==labels['ordered'][j])
            if j not in predictions:
                a.check(i==2 and j>417)
                absent[q]+=1
                continue
            k='missing'
            local='missing'
            stack=openings[who]
            if len(stack)>1:
                prior=stack[-2]
                z=messages.get(prior['request_id'])
                if z:
                    a.check(z['server_session_after_id']==prev['server_session_before_id']
                            and z['success']==(prior['status']==200)
                            and z['target_scope_id']==prior['target']
                            and z['received_s']<=prev['received_s'])
                    k='granted' if z['success'] else 'denied'
                    if z['target_scope_id']==prev['target']:
                        local=k
            tied=e['received_s']==prev['received_s']
            a.check([k,local,tied]==predictions.pop(j))
            observed[local,q]+=1
        a.check(not predictions)
    a.check(sum(observed.values())==602 and sum(absent.values())==7)
    passed=0
    for missing,denied,granted in itertools.product((1,8,9),repeat=3):
        choice=dict(missing=missing,denied=denied,granted=granted)
        valid=True
        for q,n in [(0,580),(3,22)]:
            right=sum(v for (k,y),v in observed.items() if y==q and choice[k]==1<<q)
            excluded=sum(v for (k,y),v in observed.items() if y==q and not choice[k]&(1<<q))
            valid &= 5*right>=4*n and 20*excluded<=n
        passed+=int(valid)
    a.check(passed==0)
    print(observed,absent,passed)


if __name__=='__main__':
    run(Path(sys.argv[1]),Path(sys.argv[2]))
