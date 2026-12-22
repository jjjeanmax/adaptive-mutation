"""The observation code never opens an archive or sees the schedule."""
from itertools import product
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parent
sys.path.insert(0,str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))
from observe import wire, AGE, PHASES
from workflow_phase_review.task_redemption import evaluate, empty, RULES

CONDITIONS = ('direct','redirect','changed','missing','wrong','common')


def levels():
    return list(product(range(1,6),range(1,6),range(2),range(2)))


def decide(rows,begin,tick):
    return [evaluate(r['key'],r,begin,tick,AGE,exercise=True) for r in rows]


def usable(packet,key,begin,now):
    if packet['key']==key and begin<packet['tick']<=packet['issued']<=now<begin+AGE:
        return packet['answers']
    return empty()
