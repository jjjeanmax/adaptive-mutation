"""Local stock calculations. The consumer, not the admission rule, owns the worker."""
import base64
import hashlib
import itertools
import json
from pathlib import Path
import random
import socket
import struct
import sys
import threading
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live317 as original
from live317 import use, NOW, HOST, check, exact, DOCUMENTS, totals
import phase_reserved_use as selected

SEED=317993
MODES=('observe','joint_final','probe','bounded')
TYPES={'closed':2,'open':4,'one':2,'cancel':2,'misstated':4}
EXAMPLES=(b'[[2,3,8]]',b'[[9,2,10]]')
SIGNATURES=tuple(zip(*map(totals,EXAMPLES)))
ARCHIVE=HERE/'records317c.zb64'
COMMAND=struct.Struct('!QBBQI')
REPLY=struct.Struct('!QQQ')
OLD,START,SAMPLE,REPLACE,END,DROP=range(6)


def pins():
    paths=(Path(__file__),HERE/'PLAN317C.md',Path(selected.__file__))
    return original.pins()|{f.name:hashlib.sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                            for f in paths}


def schedule(seed=SEED,blocks=12):
    rng=random.Random(seed)
    gen=0
    for b in range(blocks):
        ids=tuple(rng.sample(range(1+10000*b,10001+10000*b),3))
        rows=[(role,prior,switch,case,op,mode)
              for case,n in TYPES.items() for role,prior,switch,op,mode in
              itertools.product(range(3),range(2),range(2),range(n),MODES)]
        rng.shuffle(rows)
        for row in rows:
            gen+=1
            yield gen,b,ids,*row


def apply(fn,body):
    rows=json.loads(body)
    use_cost=(fn in (0,2)) ^ (fn>=2 and len(rows)>1)
    if use_cost:
        return sum(q*p for q,p,d in rows)
    return sum(max(0,d-q) for q,p,d in rows)


def consumer(sock,recipient,log):
    # Serial protocol. No replacement is allowed while a token remains live.
    with sock:
        generation=serial=0
        owner=unit=None
        step=0
        while raw:=exact(sock,COMMAND.size):
            g,action,config,expected,n=COMMAND.unpack(raw)
            check(0<n<=2048)
            data=exact(sock,n)
            t=NOW()
            value=0
            if action==OLD:
                check(not generation and config<=1 and not expected)
                value=apply(config,data)
            elif action==START:
                check(not generation and not expected and config<4)
                check(data in (b'C',b'U',b'M'))
                if data==b'C':
                    check(config<2)
                serial+=1
                generation=g
                owner=data
                unit=config
                step=0
                value=int(data!=b'U')
            else:
                check(g==generation and expected==serial)
                if action==SAMPLE:
                    check(step==config and step<2)
                    value=apply(unit,data)
                    step+=1
                elif action==REPLACE:
                    check(step==2 and owner==b'C' and config==0)
                    unit=1-unit
                    serial+=1
                else:
                    check(action in (END,DROP) and step==2 and config==0)
                    if action==END:
                        value=apply(unit,data)
                    generation=0
                    owner=unit=None
            log.append((g,recipient,action,t,NOW(),serial,zlib.crc32(data),value))
            sock.sendall(REPLY.pack(g,serial,value))
        check(generation==0)


class Local(original.Rig):
    def enroll(self,ids,seed):
        order=list(ids)
        random.Random(seed).shuffle(order)
        for key in order:
            with socket.socket() as service:
                service.bind((HOST,0))
                service.listen(1)
                service.settimeout(10)
                client=socket.create_connection(service.getsockname(),timeout=10)
                receiver,source=service.accept()
                check(source==client.getsockname() and source[0]==HOST)
                endpoints=(receiver.getsockname(),receiver.getpeername())
                check(endpoints not in self.peer)
                self.peer[endpoints]=(key,len(self.peer)+1)
                self.out[key]=client
                worker=threading.Thread(target=consumer,args=(receiver,key,self.logs),daemon=True)
                worker.start()
                self.threads.append(worker)


def transfer(sock,gen,action,config,serial,data):
    t=NOW()
    sock.sendall(COMMAND.pack(gen,action,config,serial,len(data))+data)
    g,idx,v=REPLY.unpack(exact(sock,REPLY.size))
    done=NOW()
    check(g==gen)
    return t,done,idx,v


def perform(rig,spec):
    gen,block,ids,role,prior,switch,case,op,policy=spec
    first=rig.out[ids[role]]
    final=rig.out[ids[(role+switch*(1+block%2))%3]]
    t=NOW()
    timing,a=rig.read(0)
    job=use.Job(gen,41,7,t,ids[0],ids[:2],totals(a),False)
    before=rig.identify(first,gen)
    previous=transfer(first,gen,OLD,prior,0,a)
    peer=rig.identify(final,gen)
    config={'open':b'U','misstated':b'M'}.get(case,b'C')
    ready=transfer(final,gen,START,op,0,config)
    slot=selected.Reservation(job,peer.channel,ready[2],peer.value,ready[1],bool(ready[3]))
    probe=[transfer(final,gen,SAMPLE,i,slot.serial,s) for i,s in enumerate(EXAMPLES)]
    result=tuple(selected.Trial(slot,i,row[1],row[3]) for i,row in enumerate(probe))
    if case=='one':
        result=result[:1]
    cut=NOW()
    prev=before._replace(received=previous[1],value=previous[3])
    original_answer=use.issue(job,before.channel,before,prev,cut)
    combined=selected.assess(job,slot,result,SIGNATURES,cut)
    record=(original_answer.view[4],combined.equivalent,combined.restricted)
    issued=NOW()
    get,b=rig.read(1)
    new=None
    current=slot.serial
    if case=='cancel':
        new=transfer(final,gen,REPLACE,0,slot.serial,b'R')
        current=new[2]
    verify=rig.identify(final,gen)
    now=NOW()
    if policy in ('joint_final','observe'):
        go=use.release(policy,original_answer,job,verify.channel,verify,now)
    else:
        go=selected.permit(combined,job,verify.channel,verify,current,now,restrict=policy=='bounded')
    result=transfer(final,gen,END if go else DROP,0,current,b if go else b'-')
    return dict(row=spec,start=t,prior=timing,before=before,previous=previous,peer=peer,
                ready=ready,probe=probe,cut=cut,issued=issued,verdict=record,get=get,
                change=new,verify=verify,now=now,go=go,result=result,stop=NOW())


def collect(dest,blocks,seed):
    check(not dest.exists())
    fp=pins()
    rig=Local()
    rows=[]
    part=dest.with_suffix('.partial')
    try:
        with part.open('xb') as f:
            for spec in schedule(seed,blocks):
                if spec[2][0] not in rig.out:
                    check(not set(spec[2]).intersection(rig.out))
                    rig.enroll(spec[2],seed+spec[1])
                row=perform(rig,spec)
                rows.append(row)
                f.write(json.dumps(row,separators=(',',':')).encode()+b'\n')
                if len(rows)%672==0:
                    f.flush()
                    print(len(rows),flush=True)
    finally:
        rig.close()
    check(len(rig.source.requests)==2*len(rows))
    check(len(rig.logs)==len(rows)*5+sum(r['change'] is not None for r in rows))
    doc=dict(pins=fp,seed=seed,blocks=blocks,python=sys.version.split()[0],platform=sys.platform,
             rows=rows,source=rig.source.requests,received=rig.logs)
    raw=json.dumps(doc,sort_keys=True,separators=(',',':')).encode()
    with dest.open('xb') as f:
        f.write(base64.b64encode(zlib.compress(raw,9))+b'\n')
    check(zlib.decompress(base64.b64decode(dest.read_bytes()))==raw)
    part.unlink()
    print(hashlib.sha256(raw).hexdigest())


if __name__=='__main__':
    if sys.argv[1:]==['--collect']:
        collect(ARCHIVE,12,SEED)
    elif sys.argv[1:]==['--smoke']:
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            collect(Path(tmp)/'smoke.zb64',1,137)
    else:
        raise SystemExit('specify --smoke or --collect')
