"""Paired physical local collector for aggregate W-Q2 and request lineage W-Q3."""
from collections import Counter
import contextlib
import gzip
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import queue
import socket
import sys
import tempfile
import time
import uuid

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from workflow_queue_redundancy.capture import ClientEndpoint, Station
from workflow_queue_v2 import stream
from method import Session
from workload import CODES,GROUPS,HORIZON,MODES,MS,PERIOD,caller,phase,wait

clock=time.monotonic_ns
FIELDS=("a","b","a_depth","b_depth")


class Observation:
    def __init__(self, station):
        self.station=station
        self.pipe=queue.Queue()
        self.previous=[[],[]]
        self.revision=[0,0]
        self.sent=[0,0]
        self.suppressed=[0,0]
        self.origin=None
        self.wake=station.condition.notify_all
        station.condition.notify_all=self.on_change
        # A random salt makes integer heap request IDs opaque to both estimators.
        self.salt=os.urandom(24)
        self.tokens={}

    def snapshot(self):
        inventory=list(self.station.items)
        if self.station.executing is not None:
            inventory.append(self.station.executing)
        per=[Counter(),Counter()]
        live_keys=set()
        for _,rid,_,_,req in inventory:
            key=(req["sid"],rid)
            live_keys.add(key)
            if key not in self.tokens:
                self.tokens[key]=hashlib.sha256(self.salt+repr(key).encode()).hexdigest()[:20]
            per[req["sid"]][req["code"],self.tokens[key]]+=1
        self.tokens={key:value for key,value in self.tokens.items() if key in live_keys}
        return [sorted((c,k,n) for (c,k),n in entries.items()) for entries in per]

    def on_change(self):
        self.wake()
        if self.origin is None:
            return
        for a,items in enumerate(self.snapshot()):
            if items!=self.previous[a]:
                self.previous[a]=items
                self.revision[a]+=1
                stamp=clock()
                if phase(stamp-self.origin)=="silence":
                    self.suppressed[a]+=1
                else:
                    self.sent[a]+=1
                    self.pipe.put(("change",a,self.revision[a],stamp,items,-1))

    def poll(self,slot):
        with self.station.condition:
            for a,items in enumerate(self.snapshot()):
                if items!=self.previous[a]:
                    raise ValueError("change published after release of queue lock")
                stamp=clock()
                if phase(stamp-self.origin)!="silence":
                    self.pipe.put(("poll",a,self.revision[a],stamp,items,slot))


def aggregates(rows):
    a=[i[2] for i in rows if i[0]=="A"]
    b=[i[2] for i in rows if i[0]=="B"]
    return dict(a=sum(a),b=sum(b),a_depth=max(a,default=0),b_depth=max(b,default=0))


def receiver(sock,conn):
    observed=[]
    while True:
        message=sock.recv(2048)
        received=clock()
        if message==b"stop":
            break
        observed.append([received,*json.loads(message)])
    conn.send(observed)
    conn.close()
    sock.close()


def group_capture(base, group, sealed, boot):
    directories=base/"dir"
    directories.mkdir()
    for i in range(14):
        (directories/str(i)).write_text(str(i))
    blocks=base/"blocks"
    blocks.write_bytes(bytes(range(128))*24)
    world=Station({"A":directories,"B":blocks})
    spy=Observation(world)
    ctx=multiprocessing.get_context("spawn")
    with contextlib.ExitStack() as clean:
        clean.callback(world.close)
        send,receive=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
        clean.callback(send.close)
        out,write=ctx.Pipe(False)
        clean.callback(out.close)
        observer=ctx.Process(target=receiver,args=(receive,write))
        observer.start()
        receive.close()
        write.close()
        actors=[]; accounts=[]; conns=[]
        for a in range(2):
            ep=ClientEndpoint(base/str(a),world,a)
            clean.callback(ep.close)
            conn,child=ctx.Pipe()
            clean.callback(conn.close)
            p=ctx.Process(target=caller,args=(child,ep.address,group,a))
            p.start()
            child.close()
            actors.append(p);accounts.append(conn.recv());conns.append(conn)
        origin=clock()+50*MS
        spy.origin=origin
        sid=[uuid.uuid4().hex for _ in actors]
        epoch=[uuid.uuid4().hex for _ in actors]
        bindings=[(uuid.uuid4().hex,group,sid[a],boot,"CLOCK_MONOTONIC",*accounts[a],origin) for a in range(2)]
        q2=[stream.Issuance(sealed.model,sealed.policy,b) for b in bindings]
        q3=[Session(sid[a],epoch[a]) for a in range(2)]
        def publish(actor,mode,t,point,basis):
            if t<=origin+HORIZON:
                send.send(json.dumps([actor,mode,t-origin,clock()-origin,point["A"],point["B"],basis],
                                     separators=(",",":")).encode())
        def make_emit(a):
            def emit(row):
                publish(a,"q2",row["tick_ns"],row["point"],row["reason"] or "fresh_queue")
            return emit
        q2emit=[make_emit(a) for a in range(2)]
        next_tick=origin+PERIOD
        def advance(now):
            nonlocal next_tick
            while next_tick<=now and next_tick<=origin+HORIZON:
                for a in range(2):
                    q2[a].advance(next_tick,q2emit[a])
                    row=q3[a].decide(next_tick)
                    publish(a,"q3",next_tick,row["point"],row["basis"])
                next_tick+=PERIOD
        for conn in conns:
            conn.send(origin)
        wait(origin)
        expected_slot=0
        prior=[None,None]
        serial=[0,0]
        reads=[];rejected=[0,0]
        while clock()<origin+HORIZON:
            now=clock()
            due=(now-origin)//(4*MS)
            if due>=expected_slot:
                spy.poll(due)
                expected_slot=due+1
            advance(clock())
            stop=min(origin+expected_slot*4*MS,next_tick,origin+HORIZON)
            try:
                kind,a,rev,source_ns,items,slot=spy.pipe.get(timeout=max(0,(stop-clock())/1e9))
            except queue.Empty:
                continue
            received=clock()
            advance(received)
            if kind=="change":
                other=1-a
                ans=q3[other].receive(sid[a],epoch[a],rev,source_ns,received,items)
                ans2=q2[other].receive(bindings[a],{},received,q2emit[other])
                if ans2!="rejected_foreign_binding" or ans!=FOREIGN_RESPONSE:
                    raise ValueError(f"foreign control {ans}/{ans2}")
                rejected[other]+=1
            if kind=="poll":
                if prior[a] is not None and slot!=prior[a]+1:
                    serial[a]+=1
                prior[a]=slot
            serial[a]+=1
            q2[a].receive(bindings[a],dict(slot=serial[a],lower_ns=source_ns,received_ns=source_ns,
                                          ok=True,**aggregates(items)),received,q2emit[a])
            q3[a].receive(sid[a],epoch[a],rev,source_ns,received,items)
            reads.append([kind,a,rev,source_ns-origin,received-origin,slot,items])
        advance(clock())
        send.send(b"stop")
        observed=out.recv()
        observer.join(3)
        calls=[row for conn in conns for row in conn.recv()]
        for p in actors:p.join(3)
        if observer.exitcode!=0 or any(p.exitcode!=0 for p in actors):
            raise RuntimeError("work process failed")
        spy.origin=None
        return dict(group=group,sid=sid,epoch=epoch,calls=calls,reads=reads,foreign_rejected=rejected,
                    events=[[r[0]-origin,*r[1:]] for r in observed],emitted=spy.sent,suppressed=spy.suppressed)


FOREIGN_RESPONSE="foreign_binding"


def main(folder):
    if os.getuid()==0:
        raise ValueError("privileged execution is not required")
    folder.mkdir()
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    reg=HERE/"registration.json"
    for fn,pin in json.loads(reg.read_bytes())["files"].items():
        if hashlib.sha256((HERE/fn).read_bytes()).hexdigest()!=pin:
            raise ValueError("registered source differs")
    q=HERE.parent/"workflow_queue_v2/measured"
    model=stream.runtime.load_model(q/"wq2-model.json",stream.MODEL_SHA,q/"wq2-policy.json",stream.POLICY_SHA)
    for group in range(GROUPS):
        with tempfile.TemporaryDirectory() as temp:
            record=group_capture(Path(temp),group,model,boot)
        record["registration_sha256"]=hashlib.sha256(reg.read_bytes()).hexdigest()
        record["boot_sha256"]=hashlib.sha256(boot.encode()).hexdigest()
        with gzip.open(folder/f"g{group:02d}.json.gz","xb") as f:
            f.write(json.dumps(record,separators=(",",":"),allow_nan=False).encode())
        print(group,flush=True)


if __name__=="__main__":
    main(Path(sys.argv[1]))
