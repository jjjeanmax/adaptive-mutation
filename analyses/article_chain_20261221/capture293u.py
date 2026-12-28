"""Matched registration study. No change to numerical consumers of 292U."""
from contextlib import ExitStack
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
import json
import os
import struct
import sys
import capture292u as old
from capture292u import need, now, recv, send, snapshot, classify, client_id, LIMIT, save

HERE=Path(__file__).parent
PINS=HERE/'pins293u.json'
LOG=HERE/'timing293u.json'
FILES=('PLAN293U.md','worker292u.py','capture292u.py','capture293u.py',
       'audit293u.py','test293u.py')
MODES=('direct','relay','lost','neighbor','stale')


def design():
    rng=Random(293)
    blocks=[]
    for block in (0,1):
        conditions=list(product(MODES,(256,65536),range(2),range(8)))
        rng.shuffle(conditions)
        blocks.append([[mode,n,swap,k%2,rng.randrange(2),rng.randrange(2),rng.randrange(2)]
                       for mode,n,swap,k in conditions])
    return blocks


def pins():
    return dict(code={p:sha256((HERE/p).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                      for p in FILES},
                design=sha256(json.dumps(design()).encode()).hexdigest())


class Binding:
    """Registered with the actual pipe object. No integer handle as key."""
    def __init__(self,channels,ids):
        self.by_channel={}
        self.cost=[]
        for ch in channels:
            t=now()
            peer=client_id(ch)
            self.by_channel[ch]=ids.get(peer,-1)
            self.cost.append(now()-t)

    def lookup(self,ch):
        if ch.closed:
            return -1
        return self.by_channel.get(ch,-1)


def observe(mode,info,slots,ids,binding):
    # The numerical data path, classification, timestamps and order of checking
    # are identical in the two arms. Only the identity lookup changes.
    due={}
    for task,(channel,request,start) in info.items():
        identity=(ids.get(client_id(channel),-1) if binding is None else binding.lookup(channel))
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
                index=info[ref][1][0]
                sample=snapshot(slots[slot],index-4 if mode=='stale' else index)
                if sample is None and now()-start<LIMIT:
                    continue
            seen=now()
            predicted=classify(identity,sample,req,seen)
            decision=now()
            result[task]=[identity,when,seen,predicted,decision,sample]
            del due[task]
    return result


def step(config,binding,arm,mode,n,part,case,turn,lane,order,epoch):
    channels,workers,slots,ids=config
    batch=[]
    info={}
    for task in (2*case+order,2*case+1-order):
        k=lane^(task%2)
        index=1+case*24+arm*12+turn*4+(part-1)*2+task%2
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
    observation=observe(mode,info,slots,ids,binding) if turn==1 else {}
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



def setup(stack,relayed):
    fresh=lambda:old.arbitrary_address('AF_PIPE')
    controls=[]
    workers=[]
    slots=[]
    ids={}
    if relayed:
        bridge=fresh()
        peers=[fresh(),fresh()]
        with old.listen(bridge) as srv:
            proxy=old.connect_worker(stack,'relay',bridge,*peers)
            controls.append(stack.enter_context(srv.accept()))
            need(recv(controls[-1])==1)
    for k in (0,1):
        key,slot=old.new_map(stack)
        slots.append(slot)
        if relayed:
            p=old.connect_worker(stack,'worker',peers[k],key)
        else:
            addr=fresh()
            with old.listen(addr) as srv:
                p=old.connect_worker(stack,'worker',addr,key)
                controls.append(stack.enter_context(srv.accept()))
                need(recv(controls[-1])==1)
        workers.append(p)
        ids[p.pid]=k
    if relayed:
        need(recv(controls[0])==[p.pid for p in workers])
        workers.append(proxy)
    return controls,workers,slots,ids


def collect():
    need(os.name=='nt')
    blocks=[]
    for plan in design():
        with ExitStack() as stack:
            configs=[setup(stack,False),setup(stack,True)]
            links=[Binding(channels,ids) for channels,_,_,ids in configs]
            need(list(links[0].by_channel.values())==[0,1])
            need(list(links[1].by_channel.values())==[-1])
            epoch=now()
            rows=[]
            for case,(mode,n,swap,start,lane,o1,o2) in enumerate(plan):
                j=int(mode=='relay')
                config=configs[j]
                pair=[None,None]
                for arm in (start,1-start):
                    binding=links[j] if arm else None
                    group=[]
                    for turn in range(3):
                        one=step(config,binding,arm,mode,n,1,case,turn,lane,o1,epoch)
                        two=step(config,binding,arm,mode,n,2,case,turn,swap^lane,o2,epoch)
                        group.append([one,two])
                    pair[arm]=group
                rows.append(pair)
            for channels,workers,_,_ in configs:
                for ch in channels:
                    send(ch,0)
                for w in workers:
                    need(w.wait(timeout=15)==0)
            blocks.append(dict(cost=[b.cost for b in links],rows=rows))
    return dict(pins=pins(),blocks=blocks)


if __name__=='__main__':
    need(sys.argv[1:] in (['--pin'],['--collect'],[]))
    save(PINS,pins(),sys.argv[1:]==['--pin'])
    if sys.argv[1:]==['--collect']:
        need(not LOG.exists())
        payload=collect()
        save(PINS,pins(),False)
        save(LOG,payload,True)
    elif not sys.argv[1:]:
        save(LOG,json.loads(LOG.read_bytes()),False)
