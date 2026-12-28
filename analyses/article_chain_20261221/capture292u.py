"""Measure a direct writer and a relayed writer without reading their final result."""
from contextlib import ExitStack
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
import json
import multiprocessing as mp
from multiprocessing.connection import Pipe, arbitrary_address
import os
import struct
import subprocess as sp
import sys
import uuid

from worker292u import client_id, listen, region, send, recv, now, need, PART

HERE=Path(__file__).parent
PLAN=HERE/'PLAN292U.md'
FILES=['worker292u.py','capture292u.py','audit292u.py','test292u.py']
PINS=HERE/'pins292u.json'
LOG=HERE/'timing292u.json'
MODES=('direct','relay','lost','neighbor')
LIMIT=250_000_000


def save(name,obj,create):
    text=json.dumps(obj,sort_keys=True,separators=(',',':'))+'\n'
    if create:
        with name.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    need(name.read_text('utf8')==text)
    print(name.name,sha256(text.encode()).hexdigest())


def design():
    rng=Random(292)
    groups=list(product(MODES,(256,65536),(0,1),range(16)))
    rng.shuffle(groups)
    return [[mode,n,swap,k,rng.randrange(2),rng.randrange(2),rng.randrange(2)]
            for mode,n,swap,k in groups]


def pins():
    paths=[PLAN]+[HERE/p for p in FILES]
    return dict(code={p.name:sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                      for p in paths},
                design=sha256(json.dumps(design()).encode()).hexdigest())


def classify(identity,observation,request,seen):
    if identity not in (0,1) or observation is None:
        return -1
    index,task,part,s,stamp=observation
    return identity if ((index,task,part)==tuple(request[:3]) and
                        s==204+part-1 and 0<stamp<seen) else -1


def snapshot(slot,index):
    off=64*index
    if slot[off+32]!=1:
        return None
    return PART.unpack_from(slot,off)


def connect_worker(stack,kind,*args):
    child=sp.Popen([sys.executable,'-B','-E','-S',str(HERE/'worker292u.py'),kind,*args],
                   stdin=sp.DEVNULL,creationflags=sp.CREATE_NO_WINDOW)
    def stop():
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=10)
    stack.callback(stop)
    return child


def accept(stack,server,pid):
    ch=stack.enter_context(server.accept())
    need(recv(ch)==1 and client_id(ch)==pid)
    return ch


def new_map(stack):
    key='Local\\study292u-'+uuid.uuid4().hex
    return key,stack.enter_context(region(key))


def setup(stack,relayed):
    fresh=lambda:arbitrary_address('AF_PIPE')
    controls=[]
    workers=[]
    slots=[]
    ids={}
    if relayed:
        bridge=fresh()
        peers=[fresh(),fresh()]
        with listen(bridge) as srv:
            proxy=connect_worker(stack,'relay',bridge,*peers)
            controls.append(accept(stack,srv,proxy.pid))
    for k in (0,1):
        key,slot=new_map(stack)
        slots.append(slot)
        if relayed:
            p=connect_worker(stack,'worker',peers[k],key)
        else:
            addr=fresh()
            with listen(addr) as srv:
                p=connect_worker(stack,'worker',addr,key)
                controls.append(accept(stack,srv,p.pid))
        workers.append(p)
        ids[p.pid]=k
    if relayed:
        need(recv(controls[0])==[p.pid for p in workers])
        workers.append(proxy)
    return controls,workers,slots,ids


def duplicate_control(c):
    # The pipe is created in the parent and only then duplicated to a child.
    send(c,os.getpid())
    need(recv(c)==0)
    c.close()


def duplicate():
    mp.set_executable(str(Path(sys.executable).with_name('pythonw.exe')))
    server,peer=Pipe()
    with server,peer:
        p=mp.get_context('spawn').Process(target=duplicate_control,args=(peer,))
        # Use the windowless sibling for this single spawned worker.
        p.start()
        try:
            actual=recv(server)
            claimed=client_id(server)
            send(server,0)
            p.join(15)
            need(actual==p.pid and p.exitcode==0)
            return dict(creator=claimed==os.getpid(),reader=claimed==actual)
        finally:
            if p.is_alive():
                p.terminate()
                p.join(5)
            p.close()


def observe(mode, info, slots, ids):
    # The delivery descriptor is local input. No worker identity from the
    # dispatch plan, slot labels, role, or reference is passed to classify().
    due={}
    for task,(channel,request,start) in info.items():
        pid=client_id(channel)
        identity=ids.get(pid,-1)
        when=now()
        due[task]=[identity,when]
    result={}
    while due:
        for task in tuple(due):
            channel,req,start=info[task]
            identity,when=due[task]
            sample=None
            if identity!=-1 and mode!='lost':
                ref=task if mode!='neighbor' else task^1
                slot=identity if mode!='neighbor' else identity^1
                sample=snapshot(slots[slot],info[ref][1][0])
                if sample is None and now()-start<LIMIT:
                    continue
            seen=now()
            predicted=classify(identity,sample,req,seen)
            decision=now()
            result[task]=[identity,when,seen,predicted,decision,sample]
            del due[task]
    return result

def step(config,mode,n,part,case,turn,lane,order,epoch):
    channels,workers,slots,ids=config
    batch=[]
    info={}
    for task in (2*case+order,2*case+1-order):
        k=lane^(task%2)
        index=1+case*12+turn*4+(part-1)*2+task%2
        req=[index,task,part,n]
        batch.append([k,req])
    if len(channels)==1:
        ch=channels[0]
        stamp=now()
        send(ch,batch)
        for k,r in batch:
            info[r[1]]=(ch,r,stamp)
    else:
        for k,r in batch:
            ch=channels[k]
            stamp=now()
            send(ch,r)
            info[r[1]]=(ch,r,stamp)
    observation=observe(mode,info,slots,ids) if turn==1 else {}
    if len(channels)==1:
        replies=recv(channels[0])
    else:
        replies=[(k,recv(channels[k])) for k in (0,1)]
    need(len(replies)==2 and len({r[1] for k,r in replies})==2)
    need(all(w.poll() is None for w in workers))
    rows=[]
    for k,response in replies:
        index,task,part2,n2,begin,used,end,total=response
        ch,request,started=info[task]
        need(response[:4]==request and part==part2 and n==n2)
        writes=[snapshot(t,index) for t in slots]
        # Independent reread of the writer's slot after both computations.
        observed,= [j for j,t in enumerate(writes) if t]
        need(k==observed and writes[k]==(index,task,part,204+part-1,used))
        need(struct.unpack_from('<QQQ',slots[k],64*index+40)==(begin,end,total))
        need(total==n*(n+1)*(2*n+1)//6+part-1)
        raw=[started-epoch,begin-epoch,used-epoch,end-epoch,total,k]
        if turn==1:
            peer,queried,seen,guess,emitted,sample=observation[task]
            if sample:
                sample=[*sample[:4],sample[4]-epoch]
            raw.extend([peer,queried-epoch,seen-epoch,guess,emitted-epoch,sample])
        rows.append((task,raw))
    return [v for k,v in sorted(rows)]


def collect(plan):
    need(os.name=='nt')
    negative=duplicate()
    need(negative==dict(creator=True,reader=False))
    rows=[]
    with ExitStack() as stack:
        configs=[setup(stack,False),setup(stack,True)]
        epoch=now()
        for case,(mode,n,swap,k,lane,o1,o2) in enumerate(plan):
            env=configs[int(mode=='relay')]
            group=[]
            for turn in range(3):
                first=step(env,mode,n,1,case,turn,lane,o1,epoch)
                second=step(env,mode,n,2,case,turn,swap^lane,o2,epoch)
                group.append([first,second])
            rows.append(group)
        for links,workers,_,_ in configs:
            for c in links:
                send(c,0)
            for w in workers:
                need(w.wait(timeout=15)==0)
    return dict(pins=pins(),negative=negative,groups=rows)


if __name__=='__main__':
    need(sys.argv[1:] in (['--pin'],['--collect'],['--smoke'],[]))
    if sys.argv[1:]==['--smoke']:
        print('transport only, not scored')
        # Separate serial data; no estimates or randomised experimental groups.
        need(duplicate()==dict(creator=True,reader=False))
        with ExitStack() as stack:
            for relayed in (False,True):
                env=setup(stack,relayed)
                step(env,'relay' if relayed else 'direct',256,1,0,0,0,0,now())
                for c in env[0]:
                    send(c,0)
                for w in env[1]:
                    need(w.wait(timeout=15)==0)
    else:
        save(PINS,pins(),sys.argv[1:]==['--pin'])
        if sys.argv[1:]==['--collect']:
            need(not LOG.exists())
            data=collect(design())
            save(PINS,pins(),False)
            save(LOG,data,True)
        elif not sys.argv[1:]:
            save(LOG,json.loads(LOG.read_bytes()),False)
