"""Reconstruct the information cut from stored public tool observations."""
from collections import Counter
import json
from pathlib import Path
import sys
import capture267 as f
from capture267 import QWEN, HUMAN, BATCH, check, HERE, canonical, verify_or_write
from phase_order_reference import Reference, episode, ARMS
from phase_order_contract import UNKNOWN

DEST = HERE/'forecasts271c.json'


def body(message):
    parts=message.get('content')
    if type(parts) is str:
        return (parts,)
    if type(parts) is list:
        return tuple(v.get('content') for v in parts
                     if type(v) is dict and type(v.get('content')) is str)
    return ()


def dialogs(reader,record,counts):
    # A matched reply must concern a previous call in this very task.
    pending={}
    used=set()
    changed=False
    for message in record['messages'][2:]:
        kind=message['role']
        if kind=='user':
            changed=True
        if kind=='assistant':
            for spec in message.get('tool_calls') or ():
                token=spec.get('id')
                expected=spec['function'],spec['args']
                if type(token) is str and token:
                    if token in used:
                        pending.pop(token,None)
                    else:
                        used.add(token)
                        pending[token]=canonical(expected)
                yield (UNKNOWN,)*len(ARMS) if changed else reader.predict(*expected)
        if kind=='tool':
            token=message.get('tool_call_id')
            spec=message.get('tool_call')
            if type(token) is not str or type(spec) is not dict:
                counts['unbound']+=1
                continue
            signature=canonical((spec.get('function'),spec.get('args')))
            if pending.pop(token,None)!=signature or changed:
                counts['mismatch_or_revision']+=1
                continue
            contents=body(message)
            counts['matched']+=int(bool(contents))
            for part in contents:
                reader.observe(part)


def forecast(name,rec,plans,counts):
    task,calls=f.project(name,rec)
    plan=plans.get(task)
    reader=Reference(task,plan)
    if name==HUMAN:
        # This excerpt contains calls, but no structured service-return links.
        rows=[reader.predict(*call) for call in calls]
    elif name==BATCH:
        rows=list(dialogs(reader,rec,counts))
    else:
        check(name in QWEN)
        rows=[]
        for call,step in zip(calls,rec['steps'],strict=True):
            rows.append(reader.predict(*call))
            reader.observe(step['obs'])
    check(len(rows)==len(calls))
    return rows,episode(rows,plan is not None)


def capture(root):
    index=f.plans(root)
    results,sets={},{}
    for name in (*QWEN,HUMAN,BATCH):
        stats=Counter()
        items=f.inputs(root,name)
        predictions=[forecast(name,rec,index,stats) for rec in items]
        sets[name]=predictions
        results[name]=dict(counts=stats,n=len(items),digest=f.sha256(canonical(predictions).encode()).hexdigest())
    files=(HERE/'PLAN271C.md',Path(__file__),Path(f.__file__),
           *(f.a.LAB/('phase_order_'+name+'.py') for name in
             ('response_context','reference','prior_reply','contract','routine_response')))
    return dict(pins={x.name:f.a.c.digest(x) for x in files},sources=f.DIGEST,
                results=results,arms=list(ARMS),phase=None,corporate=None,delivery=None),sets


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1]))[0],len(sys.argv)==3))
