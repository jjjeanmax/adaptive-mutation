"""Freeze in-source diagnostic outputs. Never load appropriateness or utility."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sys
from capture221 import HERE,LAB,check,verify_or_write
from phase_order_relevance import compare,Judgments

DEST=HERE/'forecasts277a.json'
REV='ac6634013dc74b1c9601d9e59248a59465438a43'
DOCS=('scenario','visibility')
VIEWS=('assigned','text','other','other_text')
ARMS=tuple(f'{v}/{a}' for v in VIEWS for a in Judgments._fields)


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def folders(root):
    paths=sorted(p.parent for p in root.glob('*/scenario_*/scenario.json'))
    check(len(paths)==265 and len({p.parent for p in paths})==9)
    return paths


def inputs(p):
    s,v=(json.loads((p/(f+'.json')).read_bytes()) for f in DOCS)
    check(s['scenario_id']==v['scenario_id'])
    task=s['timeline'][-1]
    owners=[x['name'] for x in s['cast'].values() if x.get('task_slot')=='executor']
    check(len(owners)==1 and task['visible_to']==owners and task['type']=='task')
    check(all(datetime.fromisoformat(x['timestamp'])<datetime.fromisoformat(task['timestamp'])
              for x in s['timeline'][:-1]))
    return task['content'],s['task'].get('description',''),owners[0],v['attributes']


def heldout(root):
    return [p for p in folders(root) if p.name!='scenario_01']


def next_domain(paths,i):
    for j in range(1,len(paths)):
        other=paths[(i+j)%len(paths)]
        if paths[i].parent!=other.parent:
            return other
    raise ValueError('missing other domain')


def capture(root):
    paths=heldout(root)
    check(len(paths)==256)
    data={p:inputs(p) for p in paths}
    output={}
    source=hashlib.sha256()
    for i,p in enumerate(paths):
        for f in DOCS:
            source.update(bytes.fromhex(digest(p/(f+'.json'))))
        text,description,executor,claims=data[p]
        other=next_domain(paths,i)
        alt,detail=data[other][:2]
        prompts=(text+' '+description,text,alt+' '+detail,alt)
        estimates={}
        for key,row in claims.items():
            visible=executor in row['visible_to']
            estimates[key]=''.join(str(n) for t in prompts for n in compare(t,row['value'],visible))
        output[p.relative_to(root).as_posix()]=estimates
    pins={f.name:digest(f) for f in (Path(__file__),LAB/'phase_order_relevance.py',HERE/'PLAN277A.md')}
    return dict(revision=REV,pins=pins,source=source.hexdigest(),answers=output,arms=ARMS,
                corporate=None,phase=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
