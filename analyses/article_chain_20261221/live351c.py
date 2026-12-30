"""Early receipt on an independent listener, with one verified read before use."""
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

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build351c as extra
import live351 as old
from live351 import b, t, verify, Slot, Trie, MODES, STRIDE

SEED='lab02-351-receiver-3'
PRED, USED = (b.ROOT/name for name in ('senderC.z','consumerC.z'))
ARMS=('before',)


def pins():
    return dict(base=old.pins(), changes={name:sha256((HERE/name).read_bytes()).hexdigest()
                for name in ['PLAN351C.md','listen351c.c','build351c.py','live351c.py','score351c.py']})


class Writer:
    def __init__(self,shared):
        self.shared=shared
        verify(c.sizeof(shared)==280)
        self.at=c.addressof(shared)
        self.write=c.PyDLL(str(extra.DLL)).submit
        self.write.argtypes=[c.c_void_p,c.c_int64,c.c_char_p]
        self.write.restype=None

    def send(self,j,masks,msg):
        a,both=masks
        verify(type(msg) is bytes and len(msg)==265)
        verify(0<j<1<<51 and 0<a<=both<=63 and a&both==a)
        self.write(self.at,(j<<12)|(both<<6)|a,msg)


class Listener:
    def __init__(self, shared, first, numbers):
        verify(type(numbers) is bytes and len(numbers)==256 and c.sizeof(shared)==280)
        self.shared=shared
        api=c.PyDLL(str(extra.DLL))
        start=api.listen_start
        start.argtypes,start.restype=[c.c_void_p,c.c_int64,c.c_char_p],c.c_void_p
        self.sample=api.listen_read
        self.sample.argtypes=[c.c_void_p,c.c_int64,c.POINTER(c.c_int64),c.c_char_p]
        self.sample.restype=c.c_int64
        self.end=api.listen_finish
        self.end.argtypes,self.end.restype=[c.c_void_p],c.c_int
        self.ptr=start(c.addressof(shared),first,numbers)
        verify(self.ptr)
        self.at=c.c_int64()
        self.addr=c.pointer(self.at)

    def get(self,seq,msg):
        verify(type(msg) is bytes and len(msg)==265)
        v=self.sample(self.ptr,seq,self.addr,msg)
        return v,self.at.value

    def close(self):
        verify(self.end(self.ptr)==1)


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
    rng = Random(483517)
    for i,group in plans():
        jobs = [('control','full'),('empty','full'),('copy','full')]+[(a,m) for a in ARMS for m in MODES]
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


def worker(pipes,shared,control):
    while True:
        job=control.recv()
        if job is None:
            return
        i,base,take,tasks=job
        slots=[Listener(s,base+k*STRIDE,t.pack("<128H",*t.data(i,k)))
               for k,s in enumerate(shared)] if take else []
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
                value,tick=slots[k].get(base+k*STRIDE+j,msg) if take else (0,0)
                registered=now()
                start=now()
                xs=t.unpack('<128H',msg[9:])
                total=sum(v*x for v,x in enumerate(xs,1))
                done=now()
                pipe.send((base,j,status,total))
                records[k].append((j,arrival,checked,registered,start,done,value,total,status,tick))
                if j+1==len(tasks[k]):
                    del waiting[pipe]
        for listener in slots:
            listener.close()
        control.send(records)


def exercise(boards,ports,slots,control,i,arm,mode,base,tasks):
    model=boards.get(arm)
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
            msg=t.packet(base,j,op,numbers)
            if arm not in ('before','copy'):
                port.send_bytes(msg)
                sent=now()
            if serial is not None:
                masks=serial.issue(method,visible)
                ready=now()
                slot.send(seq,masks,msg)
                posted=now()
            else:
                masks=(0,0)
                ready=posted=0
            if arm=='copy':
                slot.send(seq,(63,63),msg)
            if arm in ('before','copy'):
                port.send_bytes(msg)
                sent=now()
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
    start=now()
    tree=Trie(b.DLL,a,second)
    boards=dict.fromkeys(ARMS,tree)
    setup=dict(nodes=tree.nodes, build=now()-start, listener=sha256(extra.DLL.read_bytes()).hexdigest())
    setup['dll']=dll_hash
    ctx=get_context('spawn')
    shared=[ctx.RawArray(c.c_uint64,35) for k in range(2)]
    slots=[Writer(s) for s in shared]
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
    verify(len(rows)==16*8 and pins()==frozen and sha256(b.DLL.read_bytes()).hexdigest()==dll_hash)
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
