"""Replay only the input side of 41. No recipient database or phase references."""
from hashlib import sha256
import gzip
import json
from pathlib import Path
import sys
import time
import zlib

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
PATH=HERE/'closed_loop/demand41'
sys.path[:0]=[str(LAB),str(PATH),str(HERE)]
from workflow_phase_review import task_demand_map as w
from config41 import AGE
from verify41 import SEALS, check, digest

OUT=Path('G:/dissertation/Lab02/series353')
SEAL=HERE/'seal353c.json'


def pins():
    paths=[HERE/f for f in ('PLAN353C.md','capture353c.py','score353c.py')]
    paths+=[PATH/f for f in ('verify41.py','metrics41.py','observer41.py','config41.py')]
    paths+=[LAB/'workflow_phase_review'/f for f in
            ('task_demand_map.py','task_demand.py','task_bound_writes.py','task_live_object.py')]
    return {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in paths}


def save(p,raw):
    if p.exists():
        check(p.read_bytes()==raw,'existing artifact differs')
    else:
        with p.open('xb') as f:
            f.write(raw)


def dest(node):
    return OUT/(node+'_consumer.z')


def predict(msg):
    p=msg['demand']['input']
    tick=msg['demand']['output']['tick']
    check(msg['begin']==p['begin'] and msg['tick']<=msg['issued']<tick,'order')
    answer=w.assess(p['jobs'],p['requests'],p['begin'],tick,AGE,
                    msg['frame'],msg['results'],msg['issued'],exercise=True)
    return [[digest(json.dumps(job['key']).encode()),{r:answer[r][i] for r in w.RULES}]
            for i,job in enumerate(p['jobs'])]


def collect(node):
    directory=PATH/node
    raw=(directory/'index.json').read_bytes()
    check(digest(raw)==SEALS[node][1],'index')
    source=directory/'issued.jsonl.gz'
    check(digest(source.read_bytes())==json.loads(raw)['issued.jsonl.gz'],'input')
    rows=[]
    with gzip.open(source,'rb') as f:
        for i,line in enumerate(f):
            v=json.loads(line)
            check(len(v)==2,'versions')
            for msg in v:
                rows.extend(predict(msg))
            if i%80==0:
                time.sleep(.025)
    check(len(rows)==len(set(k for k,_ in rows))==10000,'scope')
    return zlib.compress(json.dumps(rows,sort_keys=True,separators=(',',':')).encode())


if __name__=='__main__':
    check(OUT.resolve(strict=True).drive.upper()=='G:','storage')
    seal=dict(pins=pins(),files={})
    for node in SEALS:
        raw=collect(node)
        save(dest(node),raw)
        seal['files'][node]=digest(raw)
        print(node,digest(raw),flush=True)
    check(pins()==seal['pins'],'source changed')
    save(SEAL,(json.dumps(seal,sort_keys=True,indent=2)+'\n').encode())
