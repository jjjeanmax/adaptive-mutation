"""Dry run only. The server chain supplies simulated assignments.

Do not turn this exercise into a claimed independent source of task labels,
arrival times or applications. Only aggregate candidate outputs are scored.
"""
from collections import Counter
from io import BytesIO
from itertools import groupby
from pathlib import Path
import json
import sys

import review161 as review
import capture149 as a
from capture161t import SEAL
from score160 import recover, reference
from prepare135 import read,save,pack,digest,HERE,check

FAULTS = ('intact','missing','other','wrong_version','expired','wrong_service',
          'delayed','delayed_other','delayed_expired','delayed_duplicate')


def exercise(rows,kind):
    idx = 0
    for at,g in groupby(rows,lambda x:x[0]):
        calls,assignments,links,late = [],[],[],[]
        for _,lane,name,before,after,service,obj,verb,*_ in g:
            idx+=1
            call = dict(session='common',task=str(lane),version=1,request=name,
                        before=before,service=service,resource=obj,method=verb)
            calls.append(call)
            links.append(dict(request=name,after=after))
            proof = dict(call,received=at-1,expires=at+2)
            if idx%10==0:
                if kind=='missing':
                    continue
                if kind.startswith('delayed'):
                    proof['received']=at+1
                    if kind=='delayed_other':
                        proof['task']=str(1-lane)
                    if kind=='delayed_expired':
                        proof['expires']=at+1
                    if kind=='delayed_duplicate':
                        late.append(proof)
                    late.append(proof)
                    continue
                if kind=='other':
                    proof['task']=str(1-lane)
                if kind=='wrong_version':
                    proof['version']=2
                if kind=='expired':
                    proof['expires']=at
                if kind=='wrong_service':
                    proof['service']=service+1
            assignments.append(proof)
        yield pack(dict(at=at,calls=calls,assignments=assignments))+b'\n'
        yield pack(dict(at=at,delivered=at+1,links=links,confirmations=late))+b'\n'


def score(root):
    a.p.provenance(root)
    check(digest(HERE/'sealed161.json')==SEAL)
    sealed = read('sealed161')
    outcomes = {k:Counter() for k in FAULTS}
    for i,record in enumerate(a.p.m.source(root)):
        rows = list(a.records(record))
        refs = reference(record)
        missing,*entry = sealed['entries'][f'r08b/{i}']
        known = recover(entry,2)[0]
        check(not missing and len(rows)==len(refs)==len(known))
        for kind in FAULTS:
            out = BytesIO()
            _,_limits = review.produce(exercise(rows,kind),out,0)
            answers = [json.loads(v) for v in out.getvalue().splitlines()]
            first,temporary = {},set()
            if kind!='intact':
                for pos,(stamp,lane,*_) in enumerate(rows,1):
                    if pos%10==0:
                        first.setdefault(lane,stamp)
                        temporary.add((stamp,lane))
            cell = outcomes[kind]
            for j,(expected,reply,row,ref) in enumerate(zip(known,answers,rows,refs,strict=True),1):
                at,lane,name = row[:3]
                affected = lane in first and at>=first[lane]
                if kind=='delayed':
                    affected = (at,lane) in temporary
                check(reply['request']==name and reply['at']==at and reply['task']==str(lane))
                check(reply['bound']==(not affected))
                mask = reply['mask']
                check(mask==(63 if affected else expected))
                cell.update(n=1,unbound=int(affected),induced=int(kind!='intact' and j%10==0),
                            right=int(mask==1<<ref[3]),excluded=int(not mask&(1<<ref[3])),
                            multiple=int(mask.bit_count()>1))
    check(i==11 and all(v['n']==6088 for v in outcomes.values()))
    for k,v in read('audit161_preliminary')['simulated_assignments'].items():
        check(outcomes[k]==v)
    return dict(observation=review.PIN, forecasts=SEAL, simulated_assignments=outcomes,
                independent_task_labels=False, corporate_validation=None)


if __name__=='__main__':
    save('audit161',score(Path(sys.argv[1])),sys.argv[2:])
