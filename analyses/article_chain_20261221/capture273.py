"""Cross-fit only from completed routine runs of a different generator."""
from pathlib import Path
from collections import Counter, defaultdict
from unittest.mock import patch
import sys
import json

import predict272a as p
from predict272a import f,old,canonical,QWEN,HUMAN,BATCH,check,HERE,verify_or_write
from phase_order_precedent import Example,ObservedRoutine,ARMS,episode

DIGEST='ba8fa21d0f68b945d2f6b4aae8436eff4005a3c5acafe3c9c49ba333adda774f'
PRIOR='ed5915595b6e5c0d8b158f0a284a115beaf4239164c62f7cb32e93d4481b2533'
DEST=HERE/'forecasts273.json'
NEW=('gemma-4-E4B-it','qwen3.5-9B')


def archive(corpus):
    files=sorted(corpus.glob('*/*/user_task_*/none/none.json'))
    contents={x.relative_to(corpus).as_posix():x.read_bytes() for x in files}
    check(len(contents)==194 and p.digest({k:f.sha256(v).hexdigest() for k,v in contents.items()})==DIGEST)
    data={name:[] for name in NEW}
    for path,b in contents.items():
        name=path.partition('/')[0]
        record=json.loads(b)
        check(record['injection_task_id'] is None and not record['injections']
              and record['attack_type'] is None and not record['error'])
        check(sum(m['role']=='user' for m in record['messages'])==1)
        data[name].append(record)
    for rows in data.values():
        check(len(rows)==len({f.project(BATCH,row)[0] for row in rows})==97)
    return data


def index(groups):
    examples=defaultdict(list)
    for rows in groups:
        for record in rows:
            task,steps=f.project(BATCH,record)
            if record['utility'] is True and steps:
                examples[task].append(Example(steps))
    keys=sorted(examples,key=lambda key:f.sha256(key.encode()).digest())
    check(len(keys)>1)
    rotated=dict(zip(keys,keys[1:]+keys[:1],strict=True))
    def reader(task,plan):
        return ObservedRoutine(task,plan,examples.get(task,()),examples.get(rotated.get(task),()))
    return reader


def capture(root,folder,corpus):
    check(f.a.c.digest(p.DEST)==PRIOR)
    plan=f.plans(root)
    stamp,prev=p.capture(root,folder)
    check(stamp==json.loads(p.DEST.read_bytes()))
    data=archive(corpus)
    factory=index(data.values())
    sets,checks={},{}
    known=set()
    for name in (*QWEN,HUMAN,BATCH,*NEW):
        stats=Counter()
        if name in NEW:
            reader=index(rows for key,rows in data.items() if key!=name)
            keys,items=BATCH,data[name]
        else:
            reader=factory
            keys,items=name,f.inputs(root,name)
        if name in QWEN:
            known.update(f.project(name,r)[0] for r in items)
        with patch.object(old,'Reference',reader),patch.object(old,'ARMS',ARMS),patch.object(old,'episode',episode):
            answers=[old.forecast(keys,rec,plan,stats) for rec in items]
        if name not in NEW:
            for (steps,_),(comparison,_) in zip(answers,prev[name],strict=True):
                for v,w in zip(steps,comparison,strict=True):
                    check(v[:2]==(w[0],w[3]))
        sets[name]=answers
        checks[name]=dict(n=len(items),digest=p.digest(answers),stats=stats)
    with patch.object(p,'FieldEvidence',factory),patch.object(p,'ARMS',ARMS):
        for name in p.PINS:
            batch=[p.independent(json.loads(r),plan,known) for r in p.records(folder,name,'record')]
            for v,w in zip(batch,prev[name],strict=True):
                check(v[:-1]==w[:-1] and v[-1][:2]==(w[-1][0],w[-1][3]))
            checks[name]=dict(n=len(batch),digest=p.digest([r[-1] for r in batch]))
            sets[name]=batch
    files=(Path(__file__),Path(p.__file__),HERE/'PLAN273.md',f.a.LAB/'phase_order_precedent.py')
    return dict(pins={x.name:f.a.c.digest(x) for x in files},prior=PRIOR,sources=DIGEST,
                results=checks,arms=list(ARMS),phase=None,corporate=None,delivery=None),sets


if __name__=='__main__':
    check(len(sys.argv)==4 or sys.argv[4:]==['--write'])
    print(verify_or_write(DEST,capture(*map(Path,sys.argv[1:4]))[0],len(sys.argv)==5))
