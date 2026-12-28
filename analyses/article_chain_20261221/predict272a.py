"""Freeze passive signals before joining the two held-out decision label files."""
from collections import Counter
import json
from pathlib import Path
import sys
from unittest.mock import patch

import predict271c as old
from predict271c import QWEN, HUMAN, BATCH, check, HERE, canonical, verify_or_write, f
from phase_order_fields import FieldEvidence, episode, ARMS
from phase_order_contract import UNKNOWN

DEST = HERE/'forecasts272a.json'
PINS = {
 'seen':'61e4a9d0c24bd1c2f70c906d44a38e90d96701127acf9b26e342a79f9fa72962',
 'unseen':'a4ffdeae5e7208f88775f79027d1971a7e24f184a20c204bf7a9a63bb5a54b77',
}
PRIOR = 'dc477ab17fe5b846c11b58fd752834b7eaa731526b3178ab15769f6998943279'


def records(folder,split,field):
    import pyarrow.parquet as pq
    path = folder/('test_'+split+'_tools.parquet')
    check(f.sha256(path.read_bytes()).hexdigest()==PINS[split] and field in ('record','label'))
    return pq.read_table(path,columns=[field])[field].to_pylist()


def prior(reader, history):
    """Stop at revision, unbound reply or unfinished call. No generated reasoning."""
    pending = None
    for m in history:
        if m['role']=='assistant' and pending is None:
            calls = m.get('tool_calls') or ()
            if len(calls)>1:
                return False
            if calls:
                pending = calls[0].get('name')
                if type(pending) is not str or not pending:
                    return False
        elif (m['role']=='tool' and pending is not None and m.get('name')==pending
              and type(m.get('content')) is str):
            reader.observe(m['content'])
            pending = None
        else:
            return False
    return pending is None


def independent(record,plans,known):
    task = record['goal']
    plan = plans.get(task)
    reader = FieldEvidence(task,plan)
    ok = prior(reader,record['history'])
    call = record['proposed_call']
    row = reader.predict(call['name'],call['arguments']) if ok else (UNKNOWN,)*len(ARMS)
    return task,(call['name'],call['arguments']),plan is not None,task not in known,ok,row


def digest(rows):
    return f.sha256(canonical(rows).encode()).hexdigest()


def capture(root,folder):
    plans = f.plans(root)
    check(f.a.c.digest(old.DEST)==PRIOR)
    prev = json.loads(old.DEST.read_bytes())
    known = set()
    sets,checks = {},{}
    for name in (*QWEN,HUMAN,BATCH):
        stats = Counter()
        items = f.inputs(root,name)
        if name in QWEN:
            known.update(f.project(name,r)[0] for r in items)
        with patch.object(old,'Reference',FieldEvidence),patch.object(old,'ARMS',ARMS),patch.object(old,'episode',episode):
            preds = [old.forecast(name,rec,plans,stats) for rec in items]
        baseline = [old.forecast(name,rec,plans,Counter()) for rec in items]
        check(digest(baseline)==prev['results'][name]['digest'])
        for (r,ep),(b,bep) in zip(preds,baseline,strict=True):
            check(ep[:2]==(bep[1],bep[3]))
            check(all(x[:2]==(y[1],y[3]) for x,y in zip(r,b,strict=True)))
        sets[name] = preds
        checks[name] = dict(n=len(items),digest=digest(preds),stats=stats)
    for name in PINS:
        batch = [independent(json.loads(r),plans,known) for r in records(folder,name,'record')]
        check(len(batch)=={'seen':531,'unseen':1322}[name])
        sets[name] = batch
        checks[name] = dict(n=len(batch),digest=digest([r[-1] for r in batch]),
                            plan=sum(r[2] for r in batch),new=sum(r[3] for r in batch),
                            bound=sum(r[2] and r[4] for r in batch))
    pins = (Path(__file__),HERE/'PLAN272.md',Path(old.__file__),Path(f.__file__),
            f.a.LAB/'phase_order_fields.py')
    for key,hash_value in prev['pins'].items():
        if key.startswith('phase_order_'):
            check(f.a.c.digest(f.a.LAB/key)==hash_value)
    return dict(pins={x.name:f.a.c.digest(x) for x in pins},prior=PRIOR,sources=PINS,
                results=checks,arms=list(ARMS),phase=None,corporate=None,delivery=None),sets


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,capture(*map(Path,sys.argv[1:3]))[0],len(sys.argv)==4))
