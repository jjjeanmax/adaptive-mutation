"""One-shot phase delivery to two serial lanes of a separate local consumer."""
import ctypes as c
from hashlib import sha256
import json
from multiprocessing import get_context
from multiprocessing.connection import wait
from pathlib import Path
from random import Random
import sys
from threading import Barrier, Thread
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build351 as b
import live349 as t
from live349 import verify
import phase_request_front as f
import phase_request_tail as tail
from phase_request_trie import Trie

SEED = 'lab02-351-receiver-1'
MODES = ('full','code','both','field','burst')
ARMS = ('front','tail','trie')
PRED, USED = (b.ROOT/name for name in ('sender.z','consumer.z'))
STRIDE = 1 << 20


def pins():
    paths = [HERE/name for name in ('PLAN351.md','live351.py','build351.py','score351.py',
                                    'trial341m.py','compat351.py')]
    paths.extend(b.LAB/('phase_request_'+name) for name in
                 ('trie.c','trie.py','front.py','tail.py','partial_index.py','boundary.py'))
    return dict(base=t.pins(), changes={x.name:sha256(x.read_bytes()).hexdigest() for x in paths})


def plans():
    import trial341m
    groups = [tuple(x[0] for x in group) for key,group in trial341m.scenario(SEED,'plan')
              if key.startswith('nine/')]
    verify(len(groups)==216)
    for i,group in enumerate(groups[:16]):
        verify(len(group)==2 and all(0<len(s)<STRIDE for s in group))
        verify({q for line in group for _,_,q in line}==set(range(6)))
        yield i,group


def cases():
    rng = Random(829351)
    for i,group in plans():
        jobs = [('control','full'),('empty','full')]+[(a,m) for a in ARMS for m in MODES]
        rng.shuffle(jobs)
        for arm,mode in jobs:
            yield i,arm,mode,group


def view(i,k,mode,ops):
    r=Random(f'{SEED}/{i}/{k}/{mode}')
    lost=False
    for j,op in enumerate(ops):
        code=mode in ('both','code') and j%16<4
        kind=mode=='both' and code
        if mode=='field':
            kind,code=r.randrange(4)==0,r.randrange(4)==0
        if mode=='burst':
            kind=code=lost
            lost=r.randrange(4)!=0 if lost else r.randrange(12)==0
        yield op,('GET' if op in 'GDCRX' else 'POST'),(None if kind else op),code


class Slot:
    """One word, no spin. Encoded id is distinct for every request in this run."""
    def __init__(self, shared):
        lib=c.PyDLL(str(b.DLL))
        self.at=c.addressof(shared)
        verify(self.at%8==0 and c.sizeof(shared)==8)
        self.shared=shared
        self.read=lib.phase_load
        self.read.argtypes,self.read.restype=[c.c_void_p],c.c_uint64
        self.write=lib.phase_store
        self.write.argtypes,self.write.restype=[c.c_void_p,c.c_uint64],None

    def send(self,j,masks):
        a,both=masks
        if not (0<j<1<<52 and 0<a<=both<=63 and a&both==a):
            raise ValueError('invalid issue')
        self.write(self.at,(j<<12)|(both<<6)|a)

    def sample(self,j):
        word=self.read(self.at)
        return (word&4095) if word>>12==j else 0


def worker(pipes,shared,control):
    slots=[Slot(s) for s in shared]
    while True:
        job=control.recv()
        if job is None:
            return
        i,base,take,tasks=job
        waiting={pipe:k for k,pipe in enumerate(pipes)}
        records=[[],[]]
        expected=[t.data(i,k) for k in range(2)]
        control.send(True)
        while waiting:
            for pipe in wait(waiting):
                k=waiting[pipe]
                msg=pipe.recv_bytes()
                arrival=now()
                j=len(records[k])
                op,status=tasks[k][j]
                verify(msg==t.packet(base,j,op,expected[k]))
                checked=now()
                value=slots[k].sample(base+k*STRIDE+j) if take else 0
                registered=now()
                start=now()
                xs=t.unpack('<128H',msg[9:])
                total=sum(v*x for v,x in enumerate(xs,1))
                done=now()
                pipe.send((base,j,status,total))
                records[k].append((j,arrival,checked,registered,start,done,value,total,status))
                if j+1==len(tasks[k]):
                    del waiting[pipe]
        control.send(records)


def exercise(boards,ports,slots,control,i,arm,mode,base,tasks):
    model=boards.get(arm)
    if model is not None and arm!='trie':
        model.guard.cache_clear()
    outputs=[[],[]]
    sync=Barrier(3)
    control.send((i,base,arm!='control',tasks))
    verify(control.recv() is True)

    def run(k):
        port=ports[k]
        serial=model.stream() if model is not None else None
        slot=slots[k]
        seen=outputs[k]
        numbers=t.data(i,k)
        obs=list(view(i,k,mode,[op for op,_ in tasks[k]]))
        sync.wait(timeout=10)
        for j,(op,method,visible,drop) in enumerate(obs):
            seq=base+k*STRIDE+j
            begin=now()
            port.send_bytes(t.packet(base,j,op,numbers))
            sent=now()
            if serial is not None:
                masks=serial.issue(method,visible)
                ready=now()
                slot.send(seq,masks)
                posted=now()
            else:
                masks=(0,0)
                ready=posted=0
            token,index,code,total=port.recv()
            received=now()
            verify((token,index)==(base,j))
            if serial is not None:
                serial.finish(None if drop else code)
            seen.append((j,begin,sent,ready,posted,*masks,received,code,total,now()))

    children=[Thread(target=run,args=(k,),daemon=True) for k in range(2)]
    for thread in children:
        thread.start()
    sync.wait(timeout=10)
    for thread in children:
        thread.join(timeout=60)
        verify(not thread.is_alive())
    verify([len(row) for row in outputs]==list(map(len,tasks)) and control.poll(10))
    return outputs,control.recv()


def run():
    verify(b.ROOT.resolve(strict=True).drive.upper()=='G:' and not PRED.exists() and not USED.exists())
    frozen=pins()
    dll_hash=sha256(b.DLL.read_bytes()).hexdigest()
    a,second=t.inputs()
    boards={}
    setup={}
    for name,factory in zip(ARMS,(f.Front,tail.Tail,lambda a,v:Trie(b.DLL,a,v))):
        start=now()
        boards[name]=factory(a,second)
        setup[name]=now()-start
    setup['nodes']=boards['trie'].nodes
    setup['dll']=dll_hash
    ctx=get_context('spawn')
    shared=[ctx.RawValue(c.c_uint64) for k in range(2)]
    slots=[Slot(s) for s in shared]
    p0,c0=ctx.Pipe()
    p1,c1=ctx.Pipe()
    p2,c2=ctx.Pipe()
    executor=ctx.Process(target=worker,args=((c0,c1),shared,c2),daemon=True)
    jobs=list(cases())
    executor.start()
    rows,results=[],[]
    try:
        for index,(i,arm,mode,group) in enumerate(jobs):
            tasks=[[(op,s) for op,s,q in line] for line in group]
            base=(2*index+1)*STRIDE
            answers,work=exercise(boards,(p0,p1),slots,p2,i,arm,mode,base,tasks)
            rows.append([i,arm,mode,answers])
            results.append([i,arm,mode,work])
        p2.send(None)
        executor.join(timeout=20)
        verify(executor.exitcode==0)
    finally:
        if executor.is_alive():
            executor.terminate()
            executor.join()
    verify(len(rows)==16*17 and pins()==frozen and sha256(b.DLL.read_bytes()).hexdigest()==dll_hash)
    seals={}
    for path,batch in ((PRED,rows),(USED,results)):
        data=zlib.compress(json.dumps(dict(rows=batch,setup=setup,pins=frozen),
                                     separators=(',',':'),sort_keys=True).encode())
        with path.open('xb') as handle:
            handle.write(data)
        seals[path.name]=sha256(data).hexdigest()
    print(json.dumps(dict(files=seals,setup=setup)))


if __name__=='__main__':
    verify(sys.argv[1:]==['--collect-once'])
    run()
