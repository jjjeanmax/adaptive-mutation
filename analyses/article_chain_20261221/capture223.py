"""Passive projection of a pre-existing, sealed two-line service journal.

No scenario states, participant roles or current results in the prediction path.
An artificial common session contains up to two independently named tasks.
"""
from collections import Counter
from itertools import groupby
from pathlib import Path
import json
import sys

import score222c as prior
from score222c import f, check, verify_or_write, HERE, a
from phase_request_task_intake import (Task, TaskModel, TaskStream, Receipt, Intake, UNKNOWN)
from phase_request_handler_history import handler

MODES = ('clean','both_bursts')
ARMS = ('separate','shared','unchecked','disagree','lost','common_fault')
CUTS = ('common','fixed')
SEAL = HERE/'sealed223.json'


def pins():
    paths = (Path(__file__),HERE/'PLAN223.md',HERE/'score222c.py',
             HERE/'capture222c.py',a.LAB/'phase_request_task_intake.py')
    return dict(previous=f.pins(),added={p.name:a.c.digest(p) for p in paths})


def previous():
    data = json.loads(prior.SEAL.read_bytes())
    check(verify_or_write(prior.SEAL,data,False)==prior.LOCK and data['pins']==f.pins())
    check(data['methods']==list(prior.METHODS))
    return data['jobs']


def replay(rows,i,mode,model,expected,flip=False):
    live,svc = {},{}
    jobs = [Task('experiment',name,1) for name in (('t','k') if flip else ('a','b'))]
    streams = {arm:TaskStream(model,'experiment') for arm in ARMS}
    for st in streams.values():
        for job in jobs:
            check(st.start(job))
    losses = iter(f.m.losses(len(rows),mode.removeprefix('both_'),i))
    snapshots,answers,faults = [],[],[]
    active = 0
    for at,part in groupby(rows,lambda z:z[0]):
        group = list(part)
        inputs = {arm:[] for arm in ARMS}
        heads = []
        for j,(_, (req,before,(service,path),method),_) in enumerate(group):
            index = len(answers)+j
            name = 'x'+str(8000-index if flip else index)
            missing = next(losses)
            kind = 0 if missing else handler(method,path)
            number = svc.setdefault(service,len(svc))
            check(number<3)
            lane = live.get(before,0 if not live else None)
            fault = False
            if lane is not None and len(live)==2:
                active += 1
                fault = active%11==0
            if fault:
                faults.append(index)
            heads.append((name,lane,missing,fault))
            op = method,number,kind
            base = streams['separate']
            hist = base.snapshot(jobs[lane],at) if lane is not None else None
            age = None if lane is None else base.active[jobs[lane]].updated
            snapshots.append((op,hist,0 if age is None or age<0 else at-age))
            for arm,items in inputs.items():
                def receipt(idx):
                    return None if idx is None else Receipt(name,jobs[idx],at)
                first = second = receipt(0 if arm=='shared' else lane)
                if fault and arm in ('common_fault','unchecked','disagree'):
                    first = receipt(1-lane)
                    if arm!='disagree':
                        second = first
                if fault and arm=='lost':
                    first = None
                items.append(Intake(name,*op,first,second))
        block = {arm:st.issue(at,tuple(inputs[arm])) for arm,st in streams.items()}
        for j,(_,lane,_,fault) in enumerate(heads):
            index = len(answers)
            exp = expected[index]
            check(block['separate'][j]==(exp[1],exp[0]))
            if fault:
                check(block['disagree'][j]==block['lost'][j]==UNKNOWN)
            check(block['common_fault'][j]==block['unchecked'][j])
            answers.append([mask for arm in ARMS for mask in block[arm][j]])
        # Only now open responses and learn newly issued aliases.
        returns = []
        for (_,(_,before,_,_),(after,status)),(name,lane,missing,fault) in zip(group,heads,strict=True):
            owner = live.pop(before,len(live))
            check(owner in (0,1) and after not in live and (lane is None or lane==owner))
            live[after] = owner
            returns.append((name,owner,None if missing else status,fault))
        for arm,st in streams.items():
            for name,owner,code,fault in reversed(returns):
                # Single-source and correlated-error controls also commit
                # against the wrong task. The other arms use the trusted close.
                k = (0 if arm=='shared' else 1-owner
                     if fault and arm in ('unchecked','common_fault') else owner)
                check(st.finish(name,jobs[k],code))
            check(st.close())
    check(len(answers)==len(rows)==len(expected) and not any(s.broken for s in streams.values()))
    return answers,faults,snapshots


def pack(answers,faults):
    blob = f.encode(bytes(x for row in answers for x in row))
    blob[1] = len(answers)
    return dict(answers=blob,faults=faults)


def freeze(root):
    stamp = pins()
    earlier = previous()
    model = TaskModel(json.loads(f.MODEL.read_bytes()))
    jobs = {}
    for i,rec in enumerate(f.m.source(root)):
        rows = f.m.incoming(rec)
        for mode in MODES:
            name = f'{i}/{mode}'
            exp = prior.decode(earlier[name])
            out = replay(rows,i,mode,model,exp)
            check(out==replay(rows,i,mode,model,exp,True))
            jobs[name] = pack(*out[:2])
    check(len(jobs)==24 and pins()==stamp)
    return dict(pins=stamp,jobs=jobs,arms=list(ARMS),cuts=list(CUTS),
                renamed=True,source=prior.LOCK)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    data = freeze(Path(sys.argv[1]))
    print(verify_or_write(SEAL,data,len(sys.argv)==3))
