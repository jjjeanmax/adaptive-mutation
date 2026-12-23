"""The observation path has no schedule, raw readback or preassigned role."""
from itertools import product
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parent
sys.path.insert(0,str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))
from observe import AGE, PHASES, wire
from workflow_phase_review.task_bound_writes import RULES, SOURCES, estimate, unknown

CONDITIONS = ('clean', 'lost_d', 'lost_f', 'lost_h', 'wrong_d', 'wrong_f', 'wrong_h',
              'registry', 'all_maps', 'wrong_order')


def levels():
    return list(product(range(1,6),range(1,6),range(2),range(2)))


def decide(frame, begin, tick):
    return [dict(key=r['key'], answers=estimate(r['key'],frame,begin,tick,AGE,exercise=True))
            for r in frame['rows']]


def apply(packet, key, begin, stamp):
    if begin < packet['tick'] <= packet['issued'] <= stamp < begin+AGE:
        matched = [x['answers'] for x in packet['results'] if x['key']==key]
        if len(matched)==1:
            return matched[0]
    return unknown()
