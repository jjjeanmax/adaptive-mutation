"""Replay only current registered signals, never hidden exercise conditions."""
from itertools import product
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parent
sys.path.insert(0,str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))
from observe import wire, AGE, PHASES
from workflow_phase_review.task_control_input import estimate, RULES, SEQUENCE

MODES = ('basic','delegate','loss','mixed','same','wrong')


def levels():
    return list(product(range(1,6),range(1,6),range(2),range(2)))


def trial_key(sid,epoch,task,tx,v,proc,cell):
    return [sid,epoch,task,tx,str(v),proc,cell]


def decide(rows,begin,tick):
    return [estimate(x['key'],x['report'],x['order'],x['mark'],begin,tick,AGE) for x in rows]


def usable(packet,key,begin,now):
    if (packet['key']!=key or not begin<packet['tick']<=packet['issued']<=now<begin+AGE):
        return {r:list(PHASES) for r in RULES}
    return packet['answers']
