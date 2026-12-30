"""Local arithmetic under Windows. The client never reports its identity."""
import ctypes
from collections import Counter
import json
import multiprocessing as mp
from multiprocessing.connection import Listener, Client
from pathlib import Path
import random
import secrets
from struct import Struct
import sys
from time import perf_counter_ns as now
from uuid import uuid4
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
OUT=Path('G:/dissertation/Lab02/series341')
DEST=OUT/'live341.z'
ARMS=('base','key','peer','withdraw')
CMD=Struct('<4Q')
START=Struct('<2Q')
DONE=Struct('<4Q')
OK=Struct('<Q')
N=4096


def check(ok):
    if not ok:
        raise ValueError('local test invariant')


def receive(conn,fmt):
    check(conn.poll(15))
    return fmt.unpack(conn.recv_bytes(fmt.size))


def arithmetic(address,secret,control):
    with Client(address,family='AF_PIPE',authkey=secret) as wire:
        while True:
            serial,job,operation,length=receive(control,CMD)
            if not serial:
                return
            if operation==2:
                check(receive(wire,OK)[0]==serial)
                control.send_bytes(DONE.pack(serial,job,0,now()))
                continue
            start=now()
            wire.send_bytes(START.pack(serial,start))
            if operation:
                total=0
                for item in range(1,length+1):
                    total+=item*item
                end=now()
                # Returned on a separate channel, checked only after estimates.
                control.send_bytes(DONE.pack(serial,job,total,end))



def peer(wire):
    fn=ctypes.WinDLL('kernel32',use_last_error=True).GetNamedPipeClientProcessId
    fn.argtypes=(ctypes.c_void_p,ctypes.POINTER(ctypes.c_ulong))
    fn.restype=ctypes.c_int
    pid=ctypes.c_ulong()
    if not fn(wire.fileno(),ctypes.byref(pid)):
        raise ctypes.WinError(ctypes.get_last_error())
    return pid.value


class Pair:
    def __init__(self):
        self.items=[]
        self.registration=now()
        ctx=mp.get_context('spawn')
        secret=secrets.token_bytes(32)
        address=r'\\.\pipe\lab02-'+uuid4().hex
        with Listener(address,family='AF_PIPE',authkey=secret) as ls:
            for j in range(2):
                parent,child=ctx.Pipe()
                p=ctx.Process(target=arithmetic,args=(address,secret,child),daemon=True)
                p.start()
                child.close()
                conn=ls.accept()
                check(p.is_alive() and p.pid==peer(conn))
                self.items.append((p,parent,conn))

    def stop(self):
        for p,c,w in self.items:
            if p.is_alive():
                c.send_bytes(CMD.pack(0,0,0,0))
            p.join(10)
            c.close()
            w.close()
            check(p.exitcode==0)

    def start(self,index,serial,job,read):
        p,c,w=self.items[index]
        c.send_bytes(CMD.pack(serial,job,read,N))
        value,started=receive(w,START)
        observed=now()
        pid=peer(w)
        check(value==serial and all(z[0].is_alive() for z in self.items))
        received=now()
        return started,observed,pid,received

    def complete(self,index,serial,job,read):
        _,c,w=self.items[index]
        if not read:
            c.send_bytes(CMD.pack(serial,job,2,0))
            w.send_bytes(OK.pack(serial))
        idx,task,value,ended=receive(c,DONE)
        check((idx,task,value)==(serial,job,N*(N+1)*(2*N+1)//6 if read else 0))
        return ended,now()


def run():
    import capture341 as c
    from phase_request_work_link import Worker,Peer,WorkLinks
    from phase_request_ingress import Grant
    from phase_request_arrival import Call,Seen
    from phase_request_outcome_history import Note
    check(DEST.resolve().drive.upper()=='G:' and not DEST.exists())
    make,binary=c.setup()
    rng=random.Random(341)
    results=[]
    for block in range(12):
        pair=Pair()
        try:
            units=tuple(Worker('task'+str(j),1,p.pid,pair.registration)
                        for j,(p,_,_) in enumerate(pair.items))
            design=[(u,v,r) for u in ('same','other','reuse') for v in (0,1) for r in range(4)]
            rng.shuffle(design)
            for condition,acked,r in design:
                offset=2*len(results)+1
                first=(block+r)%2
                second=first^int(condition=='other')
                planned=first+1 if condition=='same' else 2-first
                ordered=list(ARMS)
                rng.shuffle(ordered)
                links={'base':None,'key':{},'peer':WorkLinks(units),'withdraw':WorkLinks(units)}
                models={k:make(v) for k,v in links.items()}
                start=Call('opening','initial','POST',0,3)
                q=Call('current','next','GET',0,2)
                grants=(Grant('opening','initial',0,'next',True),)
                _,obs,pid,rec=pair.start(first,offset,first+1,0)
                stamp=Peer(pid,start.token,start.before,0,obs,rec)
                at=now()
                for k,model in models.items():
                    if k in ('peer','withdraw'):
                        check(not links[k].observe(at,start,(stamp,)) and links[k].admitted(start.token))
                    model.issue((at,start,(),None,None,()),subtype=None)
                    check(model.finish(start.token,authorizations=grants,ordinary=None))
                    if k in ('peer','withdraw'):
                        check(links[k].finish(grants))
                ack,notes=(),()
                if acked:
                    end,delivered=pair.complete(first,offset,first+1,0)
                    ack=(Seen(start.token,q.before,delivered),)
                    notes=(Note(start.token,start.before,q.before,end,delivered,True),)
                if condition=='reuse':
                    check(links['withdraw'].revoke(units[first].pid))
                begin,observed,current,received=pair.start(second,offset+1,planned,1)
                stamp=Peer(current,q.token,q.before,0,observed,received)
                tick=now()
                event=(tick,q,ack,None,None,notes)
                answers={}
                for k in ordered:
                    allowed=True
                    signal=False
                    if k in ('peer','withdraw'):
                        signal=links[k].observe(tick,q,(stamp,))
                        allowed=links[k].admitted(q.token)
                    elif k=='key':
                        links[k][q.token]=(q.before,start.token,at,tick)
                    mask=models[k].issue(event,subtype=None) if allowed else 63
                    answers[k]=[mask,int(allowed),int(signal)]
                    answers[k].append(now())
                finish,_=pair.complete(second,offset+1,planned,1)
                if not acked:
                    end,delivered=pair.complete(first,offset,first+1,0)
                check(all(z[0].is_alive() for z in pair.items))
                check(pair.registration<obs<=rec<at<begin<=observed<=received<tick)
                check((end<=delivered<begin) if acked else (max(x[3] for x in answers.values())<end))
                check(begin<finish and ((pid==current)==(first==second)))
                results.append(dict(block=block,case=condition,acked=acked,first=first,
                    order=ordered,process_match=pid==current,reader=tick-begin,
                    answers={k:[a,b,d,t-begin] for k,(a,b,d,t) in answers.items()},
                    arithmetic=finish-begin,returned=end-begin))
        finally:
            pair.stop()
    pins={f:c.digest(HERE/f) for f in ('PLAN341L.md','live341.py','timing341.py')}
    payload=dict(pins=pins,algorithm=c.pins(),binary=binary,results=results)
    with DEST.open('xb') as f:
        f.write(zlib.compress(json.dumps(payload,sort_keys=True).encode(),9))
    print(c.digest(DEST),len(results))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    run()
