"""Two local GETs, then paired release decisions on synthetic stock counts.

A single adapter owns the channels for a whole job. Only the receiving
workers measure application. The evaluator is not given their instructions.
"""
import base64
import collections
import hashlib
import http.client
import itertools
import json
from pathlib import Path
import random
import socket
import struct
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler,HTTPServer

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path[:0]=[str(HERE),str(LAB)]
import phase_recipient_use as use
import capture315 as prior

HOST='127.0.0.1'
NOW=time.perf_counter_ns
ARCHIVE=HERE/'records317.zb64'
SEED=317172
HEADER=struct.Struct('!QBBI')
RESULT=struct.Struct('!QQ')
BASE=prior.NAMES.index('us_shift_context')
OBS=('complete','lost_peer','lost_total','stale')
DOCUMENTS=[json.dumps([[i+7+k,(i*13)%33+22,(i*7)%29+30] for i in range(40)],
                      separators=(',',':')).encode('ascii') for k in (0,4)]


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation')


def pins():
    paths=[HERE/n for n in ('PLAN317.md','live317.py','capture315.py','trained315.json')]
    paths.append(LAB/'phase_recipient_use.py')
    return {f.name:hashlib.sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
            for f in paths}|{'weights':prior.seal().hex()}


def totals(data):
    items=json.loads(data)
    return (sum(q*p for q,p,t in items),sum(max(0,t-q) for q,p,t in items))


def schedule(seed=SEED,blocks=12):
    rng=random.Random(seed)
    gen=0
    for b in range(blocks):
        ids=rng.sample(range(10000,99999),3)
        rows=list(itertools.product(range(3),range(2),range(3),OBS,use.MODES))
        rng.shuffle(rows)
        for role,calc,change,obs,mode in rows:
            gen+=1
            yield gen,b,tuple(ids),role,calc,change,obs,mode


def exact(sock,n):
    data=bytearray()
    while len(data)<n:
        chunk=sock.recv(n-len(data))
        if not chunk and not data:
            return b''
        check(chunk)
        data.extend(chunk)
    return bytes(data)


def sink(sock,recipient,log):
    with sock:
        while head:=exact(sock,HEADER.size):
            gen,part,op,size=HEADER.unpack(head)
            check(op<=1 and part<=1 and 0<size<2048)
            data=exact(sock,size)
            got=NOW()
            rows=json.loads(data)
            if op==0:
                value=sum(line[0]*line[1] for line in rows)
            else:
                value=sum(d-q for q,_,d in rows if d>q)
            log.append((gen,part,recipient,got,NOW(),zlib.crc32(data),value))
            sock.sendall(RESULT.pack(gen,value))


class LocalReader(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    disable_nagle_algorithm=True

    def log_message(self,*args):
        pass

    def do_GET(self):
        check(self.client_address[0]==HOST and self.path in ('/prior','/stock'))
        index=int(self.path=='/stock')
        raw=DOCUMENTS[index]
        self.server.requests.append((index,NOW(),zlib.crc32(raw)))
        self.send_response(200)
        self.send_header('Content-Length',str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Rig:
    def __init__(self):
        self.logs=[]
        self.peer={}
        self.out={}
        self.threads=[]
        self.source=HTTPServer((HOST,0),LocalReader)
        self.source.requests=[]
        self.http=http.client.HTTPConnection(*self.source.server_address,timeout=10)
        listener=threading.Thread(target=self.source.serve_forever,args=(.02,),daemon=True)
        listener.start()
        self.threads.append(listener)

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
                worker=threading.Thread(target=sink,args=(receiver,key,self.logs),daemon=True)
                worker.start()
                self.threads.append(worker)

    def read(self,index):
        start=NOW()
        self.http.request('GET',('/prior','/stock')[index])
        response=self.http.getresponse()
        data=response.read()
        end=NOW()
        check(response.status==200 and data==DOCUMENTS[index])
        return (start,end),data

    def identify(self,sock,gen):
        recipient,ch=self.peer[(sock.getpeername(),sock.getsockname())]
        return use.Viewed(gen,41,7,ch,NOW(),recipient)

    def apply(self,sock,gen,part,op,data):
        before=NOW()
        sock.sendall(HEADER.pack(gen,part,op,len(data))+data)
        reply,number=RESULT.unpack(exact(sock,RESULT.size))
        received=NOW()
        check(reply==gen)
        return before,received,number

    def close(self):
        for sock in self.out.values():
            sock.close()
        self.http.close()
        self.source.shutdown()
        self.source.server_close()
        for thread in self.threads:
            thread.join(10)
            check(not thread.is_alive())


def views(peer,used,obs):
    if obs=='stale':
        return tuple(v._replace(generation=v.generation-1) for v in (peer,used))
    return (None if obs=='lost_peer' else peer,None if obs=='lost_total' else used)


def perform(rig,weights,row):
    gen,block,ids,role,calc,change,obs,policy=row
    engine=prior.Estimate(weights)
    fixed=change==0 and block%2==0
    first=rig.out[ids[role]]
    pinned=(first,calc) if fixed else None
    opened=NOW()
    engine.call(opened,0,True)
    timing,data=rig.read(0)
    engine.returned(timing[1],opened,200)
    job=use.Job(gen,41,7,opened,ids[0],ids[:2],totals(data),fixed)
    peer=rig.identify(first,gen)
    sent,seen,val=rig.apply(first,gen,0,calc,data)
    computed=peer._replace(received=seen,value=val)
    visible=views(peer,computed,obs)
    cut=NOW()
    forecast=use.issue(job,peer.channel,*visible,cut)
    raw=engine.call(cut,0,True)
    baseline=prior.OUT.unpack(raw)[BASE]
    record=(forecast.view,baseline,use.widen(baseline,forecast.view[4]))
    registered=NOW()
    get,doc=rig.read(1)
    if pinned is not None:
        final,fn=pinned
    else:
        final=rig.out[ids[(role+1+block%2)%3]] if change==2 else first
        fn=1-calc if change==1 else calc
    final_peer=rig.identify(final,gen)
    point=NOW()
    allow=use.release(policy,forecast,job,final_peer.channel,final_peer,point)
    consumed=rig.apply(final,gen,1,fn,doc) if allow else None
    return dict(row=row,t=opened,prior=timing,peer=peer,apply=(sent,seen,val),cut=cut,
                decision=record,registered=registered,get=get,final=final_peer,
                point=point,allow=allow,consumed=consumed,stop=NOW())


def collect(dest,blocks,seed):
    check(not dest.exists())
    fp=pins()
    weights=prior.models()
    rig=Rig()
    rows=[]
    part=dest.with_suffix('.partial')
    try:
        with part.open('xb') as f:
            for spec in schedule(seed,blocks):
                if spec[2][0] not in rig.out:
                    check(not set(spec[2]).intersection(rig.out))
                    rig.enroll(spec[2],seed+spec[1])
                row=perform(rig,weights,spec)
                rows.append(row)
                f.write(json.dumps(row,separators=(',',':')).encode()+b'\n')
                if len(rows)%288==0:
                    f.flush()
                    print(len(rows),flush=True)
    finally:
        rig.close()
    check(len(rig.source.requests)==2*len(rows))
    check(len(rig.logs)==len(rows)+sum(r['allow']for r in rows))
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
            collect(Path(tmp)/'smoke.zb64',1,713)
    else:
        raise SystemExit('specify --smoke or --collect')
