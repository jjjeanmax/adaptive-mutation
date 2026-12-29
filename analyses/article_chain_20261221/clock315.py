"""Direct and reconstructed client starts for benign loopback calls only."""
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import threading
import time

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
TARGET=HERE/'clock315.json'
NS=10**9


def check(ok):
    if not ok:
        raise ValueError('inconsistent clock control')


def pins():
    paths=[HERE/n for n in ('clock315.py','PLAN315T.md')]+[LAB/'testbed.py']
    return {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in paths}


def schedule():
    rng=Random(315)
    for block in range(32):
        modes=[(i,j) for i in (0,3) for j in (0,2)]
        rng.shuffle(modes)
        for idle,late in modes:
            yield block,idle,late


def collect():
    sys.path.insert(0,str(LAB))
    import testbed as lab
    owner=threading.current_thread()
    class Trace:
        @staticmethod
        def perf_counter():
            t=time.perf_counter()
            if threading.current_thread() is owner:
                stamps.append(t)
            return t

        def __getattr__(self,key):
            return getattr(time,key)

    def call(role,path,late):
        stamps.clear()
        before=time.perf_counter()
        status,body,duration=lab.request(world.url(role),path)
        if late:
            start=time.perf_counter()
            time.sleep(late/1000)
            sleep=time.perf_counter()-start
        else:
            sleep=0
        with world.lock:
            low=world.now()
            registered=time.perf_counter()
            world.clients.append(dict(time_s=low,status=status,latency_ms=duration))
        check(len(stamps)==2 and status==200)
        begin,end=stamps
        check(duration==(end-begin)*1000)
        return body,dict(before=stamp(before),start=stamp(begin),finish=stamp(end),
            wall=round(low*NS),registered=stamp(registered),duration=round(duration*10**6),
            wait=round(sleep*NS),ok=status)

    service=lab.Testbed()
    rows=[]
    try:
        lab.time=Trace()
        world=service.world
        world.begin(315)
        origin=time.perf_counter()
        def stamp(t):
            return round((t-origin)*NS)
        stamps=[]
        for block,idle,late in schedule():
            first,left=call('registry','/',0)
            check(first=={'target':world.active})
            if idle:
                time.sleep(idle/1000)
            second,right=call(first['target'],'/info',late)
            check(second=={'service':'example','version':1})
            rows.append(dict(block=block,idle=idle,late=late,left=left,right=right))
        check(len(world.clients)==len(world.events)==2*len(rows))
        for i,event in enumerate(world.events):
            check(event['status']==200 and event['method']=='GET')
            check(event['target']==('registry' if i%2==0 else world.active))
    finally:
        lab.time=time
        service.close()
    info={k:vars(time.get_clock_info(k)) for k in ('monotonic','perf_counter')}
    return dict(pins=pins(),rows=rows,clock=info,system=sys.platform)


def verify(doc):
    check(doc['pins']==pins())
    previous=-1
    for r,plan in zip(doc['rows'],schedule(),strict=True):
        check((r['block'],r['idle'],r['late'])==plan)
        for a,w in ((r['left'],0),(r['right'],r['late'])):
            check(a['ok']==200 and previous<a['before']<=a['start']<a['finish']<=a['registered'])
            check(abs(a['finish']-a['start']-a['duration'])<=1 and
                  a['finish']+a['wait']<=a['registered']+2)
            check(bool(w)==bool(a['wait']))
            previous=a['registered']
    print(len(doc['rows']),doc['clock'])


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--collect']))
    if sys.argv[1:]:
        check(not TARGET.exists())
        doc=collect()
        verify(doc)
        with TARGET.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n')
    verify(json.loads(TARGET.read_bytes()))
