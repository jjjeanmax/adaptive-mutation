"""Separate retrospective worker-side inference from the completed-test log."""
from itertools import combinations
import json
from pathlib import Path
import sys
import collect270a as c
from collect196 import LAB,HERE,digest,check,write,pack
from pair251a import read
from score196e import eligible, same

sys.path.insert(0,str(LAB))
from phase_task_launch import reconcile, Launch, Task, Allocation

PIN = '4d14400cc9e6c60d65bbfe16f7aa2be940e9b5612fecb3324eb942e7ab70a86d'
ARMS = ('assignment','worker','agree','at_read','swap_assignment','swap_worker',
        'swap_all','foreign','missing','late')


def attach(z, record):
    t = Task('archive',z['group'],z['build'],z['task'],'worker',str(z['run']))
    launch = Launch(t,frozenset(z['paths']),z['issued'],None)
    return (t,Allocation(t,frozenset(record['scheduler']),None),
            Allocation(t,frozenset(record['dispatch']),None),launch)


def alternatives(a,b,when,early):
    t,x,y,l = a
    other,p,q,h = b
    check(other!=t)
    full = reconcile(t,x,y,l,at=when)
    old = reconcile(t,x,y,l,at=early)[2]
    fake = p._replace(task=t),q._replace(task=t)
    changed = h._replace(task=t)
    out = (*full,old,
           reconcile(t,*fake,l,at=when)[2],
           reconcile(t,x,y,changed,at=when)[2],
           reconcile(t,*fake,changed,at=when)[2],
           reconcile(t,x,y,h,at=when)[2],
           reconcile(t,x,y,None,at=when)[2],
           reconcile(t,x,y,l._replace(received=when),at=when)[2])
    check(not any(z.available for z in out))
    return [(v.reason,sorted(v.conditional)) for v in out]


def freeze():
    src = (HERE/'worker270a.json').read_bytes()
    check(digest(src)==PIN)
    data = json.loads(src)
    check(data['source']==digest(Path(c.__file__).read_bytes()))
    check(data['plan']==digest((HERE/'PLAN270.md').read_bytes()))
    raw = read('allocation196')
    tasks,features = {},{}
    for (g,build,x),z in zip(c.jobs(),data['rows'],strict=True):
        task = x['task']
        check((z['task'],z['build'],z['group'],z['run'])==(task,build,g,0))
        check(z['count']==1 and z['issued'] is not None and z['first'] is not None)
        tasks[task] = x
        features[task] = attach(z,raw[g][task]),z['first'],z['read']
    pairs = []
    first = read('dispatch196')
    for g,v in read('transfer196').items():
        for i,j in combinations(sorted(raw[g]),2):
            x,y = tasks[i],tasks[j]
            if not (eligible(x,y,v['extra']) and same(x,y,v.get('lists',first))):
                continue
            a,at,start = features[i]
            b,bt,begin = features[j]
            pairs.append((i,j,alternatives(a,b,at,start),alternatives(b,a,bt,begin)))
    check(len(pairs)==43)
    files = (Path(__file__),Path(c.__file__),HERE/'PLAN270.md',HERE/'pair251a.py',
             HERE/'score196e.py',LAB/'phase_task_launch.py',LAB/'phase_task_allocation.py')
    return dict(pins={f.name:digest(f.read_bytes()) for f in files},
                source=PIN,arms=ARMS,pairs=len(pairs),hash=digest(pack(pairs)),
                delivery=None,corporate=None),pairs


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    write('forecasts270a',freeze()[0],len(sys.argv)==2)
