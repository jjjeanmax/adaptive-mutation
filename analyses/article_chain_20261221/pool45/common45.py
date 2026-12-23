"""Protocol constants and a common wire encoding, with no labels in the observer."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
LAB = HERE if (HERE/'workflow_phase_review').exists() else (
    HERE.parents[2]/'experiments'/'article2-attack-state-lab-v02')
sys.path.insert(0,str(LAB))
from workflow_phase_review import task_pool as pool


AGE = 250_000_000
MODES = ('clean','no_order','other_order','one_use','both_use','both_order','one_order')
BITS = ((0,0),(0,1),(1,0),(1,1))


def grid():
    return [dict(j=j,mismatch=list(m),fault=f,reuse=list(l))
            for j,m,f,l in product(range(1,6),BITS,MODES,BITS)]


def wire(value):
    return (json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':'))+'\n').encode()


def digest(raw):
    return sha256(raw).hexdigest()


def check(ok):
    if not ok:
        raise ValueError('invalid pool trial')
