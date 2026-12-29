"""Measure both on-call and after-response decisions on a common monotonic clock."""
from pathlib import Path
import sys
import json
import random
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live316 as b
from live316 import check, lab, NS
import fit316c as fit
from phase_response_context import ResponseLane, WAIT, DUE, UNKNOWN
from phase_task_last_writer import Receiver, Generation, Signal

now = time.perf_counter_ns
DEST = HERE/'records316c.json'


def pins():
    paths = [HERE/n for n in ('live316.py','live316c.py','PLAN316C.md','response316.json')]
    return b.pins() | fit.pins() | {f.name:fit.sha(f) for f in paths}


def schedule():
    rng=random.Random(31603)
    for block,level,_ in b.schedule():
        yield block,level,rng.randrange(10**8)


class Duplex:
    def __init__(self,model):
        self.model=model
        self.keep=ResponseLane(model)
        self.lock=threading.Lock()
        self.rows=[]
        self.after=False
        self.token=self.timer=self.pending=None
        self.fault=None
        self.receiver=Receiver()

    def cancel(self):
        if self.timer is not None:
            self.timer.cancel()
            self.timer=None

    def begin(self):
        with self.lock:
            check(self.token is None and not self.after)
            self.fresh=ResponseLane(self.model)
            self.token=Generation(0,0,len(self.rows)+1)
            t=self.receiver.install(self.token,assured=True)
            self.job=dict(start=t,calls=[])
            self.rows.append(self.job)

    def leave(self):
        with self.lock:
            check(self.pending is None)
            self.cancel()
            self.fresh.cancel()
            self.job['leaving']=now()
            self.after=True

    def caller(self):
        if self.after:
            with self.lock:
                t=now()
                rec=self.receiver.receive(Signal(self.token,t))
                check(rec.state=='withdrawn')
                self.job.update(registered=rec.registered,resume=t,retired=UNKNOWN)
                self.token=self.job=None
                self.after=False

    def call(self,method):
        admitted=now()
        m={'GET':0,'POST':1}[method]
        with self.lock:
            check(not self.after and self.token is not None and self.pending is None)
            self.cancel()
            t=now()
            self.pending=dict(enter=t,admit=admitted,verb=m,
                              answer=[list(v.enter(t,m)) for v in (self.keep,self.fresh)])
            self.job['calls'].append(self.pending)
            self.pending['ready']=now()

    def request(self):
        if self.pending is not None:
            check('send' not in self.pending)
            self.pending['send']=now()

    def fire(self,token,c,tickets):
        try:
            with self.lock:
                if (self.after or token is not self.token or
                        c is not self.job['calls'][-1] or self.pending is not None):
                    return
                t=now()
                out=[lane.alarm(t,ticket) for lane,ticket in zip((self.keep,self.fresh),tickets,strict=True)]
                if out[0] is not None:
                    check(out[1] is not None)
                    c.update(alarm=t,post=list(map(list,out)))
                    c['posted']=now()
                else:
                    check(out[1] is None)
                    c['skipped']=t
        except BaseException as ex:
            self.fault=ex

    def returned(self,status):
        with self.lock:
            c=self.pending
            t=now()
            tickets=[v.returned(t,c['enter'],status) for v in (self.keep,self.fresh)]
            c.update(status=status,receipt=t)
            check(c['enter']<=c['ready']<c['send']<t)
            self.pending=None
            self.timer=threading.Timer(WAIT/NS,self.fire,(self.token,c,tickets))
            self.timer.start()


class Observer(b.Probe):
    def __init__(self,model):
        super().__init__(())
        self.model=model

    def entering(self,code,offset):
        if code in self.roots and not hasattr(self.local,'s'):
            self.local.s=Duplex(self.model)
            self.streams[code]=self.local.s
        if code is self.client:
            self.local.s.call(sys._getframe(1).f_locals['method'])
        else:
            super().entering(code,offset)


def measure(model, block,level,seed):
    duration=10.0 if block%2 else 4.25
    fixture=lab.Testbed()
    try:
        with Observer(model) as observer:
            result=fixture.run(level,'static',seed,duration,'local',
                stage_seconds=.32,action_interval=.32 if block%2 else .08,
                repeat_episodes=True,episode_rest=.5,legit_interval=.08)
        origin=round(fixture.world.origin*NS)
        rows={}
        for name,code in zip(('background','episodes'),observer.roots,strict=True):
            lane=observer.streams.get(code)
            check(lane is None or lane.token is lane.fault is lane.pending is lane.timer is None)
            rows[name]=[] if lane is None else lane.rows
        check(len(rows['episodes'])==len(result['episodes']) and len(rows['background'])==1)
        check(sum(len(j['calls']) for group in rows.values() for j in group)==len(result['clients']))
        ref=[[origin+round(t['time_s']*NS),t['state']] for t in result['truth']]
        calls=[[origin+round(e['time_s']*NS),int(e['actor']=='agent'),e['status']]
               for e in result['clients']]
        return dict(block=block,level=level,seed=seed,origin=origin,
                    stop=origin+round(duration*NS),ref=ref,checks=calls,**rows)
    finally:
        fixture.close()


if __name__=='__main__':
    check(sys.argv[1:]==['--collect'] and not DEST.exists())
    partial=DEST.with_suffix('.partial')
    model=fit.load()
    old=lab.time
    try:
        lab.time=b.Clock()
        rows=[]
        with partial.open('x',encoding='utf8',newline='\n') as f:
            for i,key in enumerate(schedule()):
                row=measure(model,*key)
                rows.append(row)
                f.write(json.dumps(row,separators=(',',':'))+'\n')
                f.flush()
                print(i+1,flush=True)
        doc=dict(pins=pins(),rows=rows,python=sys.version.split()[0],platform=sys.platform)
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
        check(json.loads(DEST.read_bytes())==doc)
        partial.unlink()
    finally:
        lab.time=old
