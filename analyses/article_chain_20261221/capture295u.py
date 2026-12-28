"""Local read-through and delivery study on the 294U numerical pairs."""
from contextlib import ExitStack
from hashlib import sha256
from itertools import permutations
from pathlib import Path
from random import Random
from time import perf_counter_ns as now,process_time_ns as cpu
import json
import mmap
import os
import struct
import subprocess as sp
import sys
import uuid
import capture294u as prev
from capture294u import need,write,digest,send,take,post,SIZE,queue

HERE=Path(__file__).parent
FILES=['PLAN295U.md','capture294u.py','audit294u.py','capture295u.py','audit295u.py','test295u.py']
PINS=HERE/'pins295u.json'
DATA=HERE/'timing295u.json'


def usage():
    import ctypes as C
    from ctypes import wintypes as W
    lib=C.WinDLL('kernel32',use_last_error=True)
    lib.GetCurrentProcess.restype=W.HANDLE
    f=lib.QueryProcessCycleTime
    f.argtypes=(W.HANDLE,C.POINTER(C.c_ulonglong))
    f.restype=W.BOOL
    stamp=C.c_ulonglong()
    need(f(lib.GetCurrentProcess(),C.byref(stamp)))
    return cpu(),stamp.value


def report_cost(start):
    t,c=usage()
    send([t-start[0],c-start[1]])


def schedule():
    rng=Random(295)
    orders=list(permutations(range(3)))
    cfg=prev.design()
    by_mode={}
    plan=[]
    for group in cfg:
        key=tuple(group[:2])
        remaining=by_mode.setdefault(key,[])
        if not remaining:
            remaining.extend(orders)
            rng.shuffle(remaining)
        plan.append([group,list(remaining.pop())])
    return plan


def pins():
    return dict(code={f:digest(HERE/f) for f in FILES},
                design=sha256(json.dumps(schedule()).encode()).hexdigest())


def guarded(i,estimate,opened,still_open):
    return estimate if i==opened==still_open else -1


def direct(area,streams,seed,orders,start,mode,events,signal):
    result=[]
    initial=seed*seed
    for j,d in enumerate(orders):
        ix=start+j
        a,b=streams[d],streams[1-d]
        off=64*ix
        begin=now()
        post(events,ix,1)
        piece=initial+sum(x*x for x in a[:8])
        struct.pack_into('<II',area,off+8,ix,piece)
        applied=now()
        post(events,ix,2)
        view=ix
        if j and mode=='lost':
            view=0
        if j and mode=='stale':
            view=ix-1
        # The publication byte is written once, after the value and generation.
        struct.pack_into('<II',area,off+16,ix,view)
        area[off+24]=1
        if signal is not None:
            post(signal,ix,view)
        piece=struct.unpack_from('<I',area,off+12)[0]
        first=piece+sum(x*x for x in a[8:])
        second=sum(x*x for x in b)
        done=now()
        total=first+second
        struct.pack_into('<I',area,off+16,0)
        post(events,ix,3)
        result.append([begin,applied,done,first,second,total])
    return result


def numeric(area,events,relay,wake):
    send(1)
    for line in sys.stdin:
        msg=json.loads(line)
        if not msg:
            break
        arm,start,mode,n,seed,old,plan,replace=msg
        data=area[SIZE:SIZE+2*n]
        signals=(data[:n],data[n:])
        args=(area,signals,seed,(old,plan^replace),start,mode,events)
        a=prev.trial(*args,relay,False)
        b=(prev.trial(*args,relay,True) if arm==0 else
           direct(*args,wake if arm==1 else None))
        c=prev.trial(*args,relay,False)
        send([sha256(data).hexdigest(),[a,b,c]])


def local_reader(area,events,wake,go,count,arm):
    base=usage()
    send(1)
    for i in range(count):
        start=i*2+1+arm*2*count
        need(take(go)==(start,0))
        obs=[]
        output=[]
        checks=[]
        for ix in (start,start+1):
            off=64*ix
            if arm==1:
                key,passed=take(wake)
                need(key==ix and area[off+24]==1)
            else:
                while area[off+24]!=1:
                    pass
            opening,view=struct.unpack_from('<II',area,off+16)
            if arm==1:
                need(view==passed)
            ref=struct.unpack_from('<II',area,off)
            sample=struct.unpack_from('<II',area,64*view+8) if view else None
            seen=now()
            estimate=prev.identify(ix,ref,sample)
            issued=now()
            post(events,ix,4)
            last=struct.unpack_from('<I',area,off+16)[0]
            accepted=guarded(ix,estimate,opening,last)
            received=now()
            post(events,ix,5)
            obs.append([ix,ref,sample,seen,estimate,issued])
            output.append([ix,accepted,received])
            checks.append([opening,last])
        send([obs,output,checks])
    report_cost(base)


def launch(stack,role,name,handles,*nums):
    si=sp.STARTUPINFO(lpAttributeList={'handle_list':handles})
    p=sp.Popen([sys.executable,'-B','-E','-S',__file__,role,name,
                *map(str,handles),*map(str,nums)],text=True,stdin=sp.PIPE,stdout=sp.PIPE,
               creationflags=sp.CREATE_NO_WINDOW,startupinfo=si)
    def stop():
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=10)
        p.stdout.close()
        p.stdin.close()
    stack.callback(stop)
    need(receive(p)==1)
    return p


def receive(p):
    return json.loads(p.stdout.readline())


def collect(trials):
    with ExitStack() as stack:
        events,relay,route,wake,g1,g2=[queue(stack) for _ in range(6)]
        name='Local\\numeric295u-'+uuid.uuid4().hex
        area=stack.enter_context(mmap.mmap(-1,2*SIZE,tagname=name))
        count=len(trials)
        need(6*count<4096)
        for i,((mode,n,k,plan,old,s,order),_) in enumerate(trials):
            ticks=(1,1) if mode=='equal' else (1,2) if s%2 else (2,1)
            for arm in range(3):
                first=2*(i+arm*count)+1
                for ix in (first,first+1):
                    struct.pack_into('<II',area,64*ix,*(s*s+8*(s+d)**2 for d in ticks))
        q=launch(stack,'recipient','-',[events,route],2*count)
        middle=launch(stack,'observer',name,[events,relay,route],2*count)
        notify=launch(stack,'local',name,[events,wake,g1],count,1)
        poll=launch(stack,'local',name,[events,wake,g2],count,2)
        worker=launch(stack,'numeric',name,[events,relay,wake])
        epoch=now()
        rows=[]
        for i,((mode,n,k,plan,old,s,order),arms) in enumerate(trials):
            ticks=(1,1) if mode=='equal' else (1,2) if s%2 else (2,1)
            payload=b''.join(bytes([s+off])*8+bytes(range(s+2+d,s+10+d))*((n-8)//8)
                             for d,off in enumerate(ticks))
            area[SIZE:SIZE+2*n]=payload
            row=[None]*3
            for arm in arms:
                start=2*(i+arm*count)+1
                msg=json.dumps([arm,start,mode,n,s,old,plan,plan^order])+'\n'
                if arm:
                    post(g1 if arm==1 else g2,start,0)
                worker.stdin.write(msg)
                worker.stdin.flush()
                hash_,jobs=receive(worker)
                need(hash_==sha256(payload).hexdigest())
                if arm:
                    obs,out,checks=receive(notify if arm==1 else poll)
                else:
                    obs,out,checks=receive(middle),receive(q),None
                trace=[take(events) for j in range(10)]
                for turn,tasks in enumerate(jobs):
                    for record in tasks:
                        for j in range(3 if turn==1 else 2):
                            record[j]-=epoch
                for sample,arrival in zip(obs,out,strict=True):
                    sample[3]-=epoch
                    sample[5]-=epoch
                    arrival[2]-=epoch
                row[arm]=[jobs,obs,out,trace,hash_,checks]
            rows.append(row)
        elapsed=now()-epoch
        worker.stdin.write('[]\n')
        worker.stdin.flush()
        costs=[receive(p) for p in (middle,q,notify,poll)]
        for p in (worker,middle,q,notify,poll):
            need(p.wait(timeout=10)==0)
    return dict(rows=rows,elapsed=elapsed,receiver_cpu=costs)


if __name__=='__main__':
    args=sys.argv[1:]
    if args and args[0] in ('recipient','observer','numeric','local'):
        import _overlapped as ipc
        prev.ipc=ipc
        role,name,*ints=args
        if role=='recipient':
            begin=usage()
            prev.receiver(*map(int,ints))
            report_cost(begin)
        else:
            need(name.startswith('Local\\numeric295u-'))
            with mmap.mmap(-1,2*SIZE,tagname=name,
                           access=mmap.ACCESS_WRITE if role=='numeric' else mmap.ACCESS_READ) as area:
                if role=='observer':
                    begin=usage()
                    prev.observer(area,*map(int,ints))
                    report_cost(begin)
                else:
                    (numeric if role=='numeric' else local_reader)(area,*map(int,ints))
    else:
        need(args in ([],['--pin'],['--collect']))
        write(PINS,pins(),args==['--pin'])
        if args==['--collect']:
            import _overlapped as ipc
            prev.ipc=ipc
            need(not DATA.exists())
            data=collect(schedule())
            write(PINS,pins(),False)
            write(DATA,dict(pins=pins(),**data),True)
        elif not args:
            write(DATA,json.loads(DATA.read_bytes()),False)
