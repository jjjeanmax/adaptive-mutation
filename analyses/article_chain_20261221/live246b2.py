"""Второй контроль 246Б. Поступление по событию начала предыдущего сжатия."""
from base64 import b64encode
from itertools import product
import json
import random
import sys
import zlib

import live246b as x
from live246b import now, check

LOCK = x.HERE / 'pins246b2_run.json'
DEST = x.HERE / 'records246b2.zb64'
CODES = tuple(product(('GET','POST'),range(7)))


def pins():
    paths = [x.HERE/n for n in ('live246b2.py','PLAN246B2.md','score246b2.py',
                                 'test_live246b2.py','pins246b.json')]
    paths += [x.LAB/n for n in ('phase_request_path_model.py','phase_request_direct.py',
                                'phase_request_source_choice.py','phase_request_two_lines.py',
                                'phase_request_dispatch_tree.py','phase_request_compact_tree.c')]
    return dict(base=x.pins(),extra={p.name:x.digest(p) for p in paths})


def schedule(probe=False):
    rows = list(product(range(2),x.KINDS,range(14),range(14)))
    random.Random(246222).shuffle(rows)
    return rows[:40] if probe else rows


def event(token,start,sample,previous,code):
    docs,samples=x.document(token,start,sample,previous)
    method,kind=CODES[code]
    docs[0]['method']=docs[1]['method']=docs[2]['calls'][0]['method']=method
    docs[1]['kind']=docs[2]['calls'][0]['kind']=kind
    # Входы после присвоения численных обозначений считаются готовыми.
    docs[2]['at']=now()
    return docs,samples


class Recorder:
    """Регистрирует именно аргументы и ответ неизменённого алгоритма."""
    def __init__(self,model):
        self.model=model
        self.args=[]
    def infer(self,history,method,service,kind):
        pair=self.model.infer(history,method,service,kind)
        self.args.append((history,method,service,kind,pair))
        return pair


class Target(x.Job):
    def __init__(self,kind,old,cur,model):
        self.kind=kind
        self.token='t0'
        self.i=0
        self.output=x.SimpleQueue()
        self.owner=True
        t=self.stats=dict(index=0,kind=kind,setup=now())
        self.operands=tuple(bytes(bytearray(x.RAW)) for _ in range(2))
        stamp=now()
        seats=[dict(op='seat',session='s',issued=stamp,at=stamp,until=stamp+60*x.GAP,
                    slot=f'w{j}',generation=1,task=f'j{j}',version=1,attempt=f'a{j}')
               for j in range(2)]
        opened=now()
        self.recorder=Recorder(model) if model else None
        self.observer=x.EntryObserver(seats,self.recorder,self.operands,opened) if model else None
        if self.observer:
            self.registry=self.observer.state.registry
            self.frame=self.observer.state.frames[0]
        else:
            self.registry=x.ExecutionFrames()
            self.frame=self.registry.open('w0',1,self.operands[0],opened)
        self.sample=(self.frame,self.operands[0])
        self.cur=cur
        if kind!='first':
            start=now()
            events,samples=event('warm',start,self.sample,False,old)
            if self.observer:
                a,=self.observer.begin(events,samples,start)
                check(a[:2]==x.UNKNOWN and a.index==0)
            check(x.numeric(self.frame.operand)==x.REF)
            close=x.close('warm')
            if self.observer:
                check(self.observer.finish(close,now()))
            t['warm']=close['at']
            t['warm_cut']=events[-1]['at']
        else:
            t['warm']=None
        if self.observer:
            s=self.observer.state
            t['previous']=s.histories[0].last
            t['past']=s.histories[0].past
            t['other']=s.histories[1].past
            t['lane']=s.live.get('b0')
            t['frame']=s.registry.current(self.frame) and self.frame.operand is self.operands[0]
        t['prepared']=now()

    def post(self,worker,monitor):
        t=self.stats
        start=t['start']=now()
        self.events,self.samples=event(self.token,start,self.sample,self.kind!='first',self.cur)
        t['work']=self.events[1]['at']
        t['sampled']=self.samples[0][2]
        t['cut']=self.events[2]['at']
        t['available']=now()
        worker.put(self)
        t['posted']=now()
        if self.observer:
            monitor.put(self)
            t['copied']=now()


class Prior:
    def __init__(self):
        self.notice=x.SimpleQueue()
        self.payload=bytes(bytearray(x.RAW))
    def perform(self,counters):
        self.notice.put(True)
        self.begin=now()
        payload=x.numeric(self.payload)
        self.done=now()
        check(payload==x.REF)


def execute(executor,monitor,kind,old,cur,model):
    job=Target(kind,old,cur,model)
    prior=Prior()
    executor.queue.put(prior)
    check(prior.notice.get() is True)
    job.post(executor.queue,monitor.queue)
    executor.confirm(prior)
    executor.confirm(job)
    if model:
        monitor.confirm(job)
        job.stats['args']=job.recorder.args
    job.finish()
    return dict(job.stats,previous_begin=prior.begin,previous_done=prior.done)


def collect(probe):
    stamp=pins()
    check(x.NATIVE and stamp==json.loads(LOCK.read_bytes()))
    model=x.CompactModel(json.loads((x.HERE/'model222.json').read_bytes()))
    worker,observer=x.Lane(True),x.Lane(False)
    pairs=[]
    try:
        for rev,kind,old,cur in schedule(probe):
            order=('observed','control') if rev else ('control','observed')
            runs={k:execute(worker,observer,kind,old,cur,model if k=='observed' else None)
                  for k in order}
            pairs.append(dict(rev=rev,kind=kind,old=old,cur=cur,runs=runs))
    finally:
        worker.shutdown()
        observer.shutdown()
    check(stamp==pins())
    return dict(pins=stamp,pairs=pairs,python=list(sys.version_info[:3]),
                native=x.digest(x.Path(sys.modules['_phase_compact'].__file__)),
                compression=zlib.ZLIB_RUNTIME_VERSION)


if __name__=='__main__':
    check(sys.argv[1:] in (['--pin'],['--probe'],['--write']))
    if sys.argv[1]=='--pin':
        with LOCK.open('xb') as f:
            f.write(x.pack(pins()))
        print('SHA-256',x.digest(LOCK))
    elif sys.argv[1]=='--probe':
        import score246b2
        print('Проба',score246b2.score(json.loads(x.pack(collect(True))),True)['n'])
    else:
        check(not DEST.exists())
        blob=b64encode(zlib.compress(x.pack(collect(False)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('SHA-256',x.digest(DEST))
