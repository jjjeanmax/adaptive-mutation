"""On Windows, all three actors communicate through this study's local IPC."""
from contextlib import ExitStack
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import mmap
import os
import struct
import subprocess as sp
import sys
import uuid

HERE=Path(__file__).parent
FILES=['PLAN294U.md','capture294u.py','audit294u.py','test294u.py']
ACTUAL=HERE/'timing294u.json'
PINS=HERE/'pins294u.json'
SIZE=64*4096
MODES=['direct','lost','stale','equal']


def need(condition):
    if not condition:
        raise ValueError('inconsistent numeric trial')


def design():
    rng=Random(294)
    trials=[]
    for mode,n,k in product(MODES,(256,65536),range(32)):
        plan=k%2
        old=(k//2)%2
        switch=rng.randrange(2)
        seed=rng.randrange(1,30)
        trials.extend([[mode,n,k,plan,old,seed,v] for v in (switch,1-switch)])
    rng.shuffle(trials)
    return trials


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def pins():
    return dict(code={p:digest(HERE/p) for p in FILES},
                design=sha256(json.dumps(design()).encode()).hexdigest())


def identify(ix,reference,sample):
    if not sample or sample[0]!=ix:
        return -1
    choices=[i for i,x in enumerate(reference) if x==sample[1]]
    return choices[0] if len(choices)==1 else -1


def write(path,data,create):
    text=json.dumps(data,sort_keys=True,separators=(',',':'))+'\n'
    if create:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    need(path.read_text('utf8')==text)
    print(path.name,digest(path))


def send(x):
    print(json.dumps(x,separators=(',',':')),flush=True)


def post(h,x,y):
    ipc.PostQueuedCompletionStatus(h,x,y,1)


def take(h):
    ok,x,y,z=ipc.GetQueuedCompletionStatus(h,10000)
    need(ok==0 and z==1)
    return x,y


def trial(area,streams,seed,orders,start,mode,events,signal,measured):
    out=[]
    common=seed*seed
    for j,order in enumerate(orders):
        ix=start+j
        a,b=streams[order],streams[1-order]
        begin=now()
        if measured:
            post(events,ix,1)
        piece=common+sum(v*v for v in a[:8])
        if measured:
            offset=ix*64
            struct.pack_into('<II',area,offset+8,ix,piece)
            applied=now()
            post(events,ix,2)
            view=ix
            if j and mode=='lost':
                view=0
            elif j and mode=='stale':
                view=ix-1
            post(signal,ix,view)
            # Continue from the actual externally visible working accumulator.
            piece=struct.unpack_from('<I',area,offset+12)[0]
        first=piece+sum(v*v for v in a[8:])
        second=sum(v*v for v in b)
        # The two completed partial energies are now used for the final sum.
        finished=now()
        total=first+second
        if measured:
            post(events,ix,3)
            out.append([begin,applied,finished,first,second,total])
        else:
            out.append([begin,finished,first,second,total])
    return out


def worker(area,events,signal):
    send(1)
    for line in sys.stdin:
        data=json.loads(line)
        if not data:
            return
        start,mode,n,seed,old,plan,overridden=data
        order=plan^overridden
        payload=area[SIZE:SIZE+2*n]
        streams=payload[:n],payload[n:]
        results=[trial(area,streams,seed,(old,order),start,mode,
                       events,signal,mark) for mark in (False,True,False)]
        send([sha256(payload).hexdigest(),results])


def observer(area,events,signal,output,count):
    send(1)
    for expected in range(1,count+1):
        ix,view=take(signal)
        need(ix==expected)
        ref=struct.unpack_from('<II',area,64*ix)
        sample=struct.unpack_from('<II',area,64*view+8) if view else None
        seen=now()
        estimate=identify(ix,ref,sample)
        issued=now()
        post(events,ix,4)
        post(output,ix,estimate+1)
        if ix%2:
            one=[ix,ref,sample,seen,estimate,issued]
        else:
            send([one,[ix,ref,sample,seen,estimate,issued]])


def receiver(events,output,count):
    send(1)
    for expected in range(1,count+1):
        ix,x=take(output)
        estimate=x-1
        need(ix==expected and estimate in (-1,0,1))
        arrived=now()
        post(events,ix,5)
        if ix%2:
            one=[ix,estimate,arrived]
        else:
            send([one,[ix,estimate,arrived]])


def child(stack,role,name,handles,*args):
    si=sp.STARTUPINFO(lpAttributeList={'handle_list':handles})
    p=sp.Popen([sys.executable,'-B','-E','-S',__file__,role,name,
                *map(str,handles),*map(str,args)],stdin=sp.PIPE,stdout=sp.PIPE,
               creationflags=sp.CREATE_NO_WINDOW,startupinfo=si,text=True)
    def stop():
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=10)
        p.stdin.close()
        p.stdout.close()
    stack.callback(stop)
    need(json.loads(p.stdout.readline())==1)
    return p


def queue(stack):
    import _winapi
    h=ipc.CreateIoCompletionPort(ipc.INVALID_HANDLE_VALUE,0,0,1)
    stack.callback(_winapi.CloseHandle,h)
    os.set_handle_inheritable(h,True)
    return h


def collect(trials):
    with ExitStack() as stack:
        events,signal,output=(queue(stack) for _ in range(3))
        name='Local\\numeric294u-'+uuid.uuid4().hex
        area=stack.enter_context(mmap.mmap(-1,2*SIZE,tagname=name))
        count=len(trials)*2
        need(count<4096)
        for i,(mode,n,k,plan,old,s,order) in enumerate(trials):
            for ix in (2*i+1,2*i+2):
                ticks=(1,1) if mode=='equal' else (1,2) if s%2 else (2,1)
                struct.pack_into('<II',area,64*ix,*(s*s+8*(s+d)**2 for d in ticks))
        r=child(stack,'receiver','-',[events,output],count)
        o=child(stack,'observer',name,[events,signal,output],count)
        w=child(stack,'worker',name,[events,signal])
        epoch=now()
        rows=[]
        for i,(mode,n,k,plan,old,s,order) in enumerate(trials):
            start=2*i+1
            ticks=(1,1) if mode=='equal' else (1,2) if s%2 else (2,1)
            payload=b''.join(bytes([s+off])*8+bytes(range(s+2+d,s+10+d))*((n-8)//8)
                             for d,off in enumerate(ticks))
            area[SIZE:SIZE+2*n]=payload
            w.stdin.write(json.dumps([start,mode,n,s,old,plan,plan^order])+'\n')
            w.stdin.flush()
            jobs,observed,delivered=[json.loads(p.stdout.readline()) for p in (w,o,r)]
            received,jobs=jobs
            need(received==sha256(payload).hexdigest())
            trace=[take(events) for j in range(10)]
            for turn,run in enumerate(jobs):
                for record in run:
                    for j in range(3 if turn==1 else 2):
                        record[j]-=epoch
            for sample,arrival in zip(observed,delivered,strict=True):
                sample[3]-=epoch
                sample[5]-=epoch
                arrival[2]-=epoch
            rows.append([jobs,observed,delivered,trace,received])
        w.stdin.write('[]\n')
        w.stdin.flush()
        for p in (w,o,r):
            need(p.wait(timeout=10)==0)
        return rows


if __name__=='__main__':
    args=sys.argv[1:]
    if args and args[0] in ('worker','observer','receiver'):
        import _overlapped as ipc
        role,name,*ints=args
        if role=='receiver':
            receiver(*map(int,ints))
        else:
            need(name.startswith('Local\\numeric294u-'))
            with mmap.mmap(-1,2*SIZE,tagname=name,
                           access=mmap.ACCESS_READ if role=='observer' else mmap.ACCESS_WRITE) as area:
                (worker if role=='worker' else observer)(area,*map(int,ints))
    else:
        need(args in ([],['--pin'],['--collect']))
        write(PINS,pins(),args==['--pin'])
        if args==['--collect']:
            import _overlapped as ipc
            need(not ACTUAL.exists())
            rows=collect(design())
            write(PINS,pins(),False)
            write(ACTUAL,dict(pins=pins(),rows=rows),True)
        elif not args:
            write(ACTUAL,json.loads(ACTUAL.read_bytes()),False)
