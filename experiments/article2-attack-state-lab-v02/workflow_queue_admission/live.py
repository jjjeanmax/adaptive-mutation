"""Paired prospective local queue observation, with and without on-admission evidence."""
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
from workflow_queue_admission.method import Session as Admission
from workflow_queue_lineage.method import Session as Lineage
from workflow_queue_lineage.workload import GROUPS, HORIZON, MS, PERIOD, caller, phase, wait

MODES = ("q3", "q4")
clock=time.monotonic_ns



class Observation:
    def __init__(self, station, sid, epoch):
        self.station=station
        self.sid=sid
        self.epoch=epoch
        self.proofs=[{}, {}]
        self.source_history=[]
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

    def with_proof(self, a, items):
        return [(c,token,depth,self.proofs[a][token]) for c,token,depth in items]

    def on_change(self):
        self.wake()
        if self.origin is None:
            return
        for a,items in enumerate(self.snapshot()):
            if items!=self.previous[a]:
                self.previous[a]=items
                self.revision[a]+=1
                stamp=clock()
                revision=self.revision[a]
                old=self.proofs[a]
                self.proofs[a]={
                    token: old.get(token) or (self.sid[a],self.epoch[a],code,token,depth,stamp,revision)
                    for code,token,depth in items
                }
                # Physical inventory for independent receipt auditing, never fed to an estimator.
                self.source_history.append([a,revision,stamp-self.origin,items])
                if phase(stamp-self.origin)=="silence":
                    self.suppressed[a]+=1
                else:
                    self.sent[a]+=1
                    self.pipe.put(("change",a,self.revision[a],stamp,self.with_proof(a,items),-1))

    def poll(self,slot):
        with self.station.condition:
            for a,items in enumerate(self.snapshot()):
                if items!=self.previous[a]:
                    raise ValueError("change published after release of queue lock")
                stamp=clock()
                if phase(stamp-self.origin)!="silence":
                    self.pipe.put(("poll",a,self.revision[a],stamp,self.with_proof(a,items),slot))


def relative_rows(rows, origin):
    recorded=[]
    for code,token,depth,proof in rows:
        binding=list(proof)
        binding[5]-=origin
        recorded.append([code,token,depth,binding])
    return recorded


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


def group_capture(base, group):
    directories=base/"dir"
    directories.mkdir()
    for i in range(14):
        (directories/str(i)).write_text(str(i))
    blocks=base/"blocks"
    blocks.write_bytes(bytes(range(128))*24)
    world=Station({"A":directories,"B":blocks})
    sid=[uuid.uuid4().hex for _ in range(2)]
    epoch=[uuid.uuid4().hex for _ in range(2)]
    spy=Observation(world,sid,epoch)
    with world.condition:
        if any(spy.snapshot()):
            raise ValueError("observer must start from a verified empty inventory")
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
        actors=[]; conns=[]
        for a in range(2):
            ep=ClientEndpoint(base/str(a),world,a)
            clean.callback(ep.close)
            conn,child=ctx.Pipe()
            clean.callback(conn.close)
            p=ctx.Process(target=caller,args=(child,ep.address,group,a))
            p.start()
            child.close()
            conn.recv()  # caller readiness only; PID remains outside estimator input
            actors.append(p);conns.append(conn)
        origin=clock()+50*MS
        spy.origin=origin
        arms=[{"q3":Lineage(sid[a],epoch[a]),"q4":Admission(sid[a],epoch[a])} for a in range(2)]
        def publish(actor,mode,t,point,basis):
            if t<=origin+HORIZON:
                send.send(json.dumps([actor,mode,t-origin,clock()-origin,point["A"],point["B"],basis],
                                     separators=(",",":")).encode())
        next_tick=origin+PERIOD
        def advance(now):
            nonlocal next_tick
            while next_tick<=now and next_tick<=origin+HORIZON:
                for a in range(2):
                    for mode in MODES:
                        row=arms[a][mode].decide(next_tick)
                        publish(a,mode,next_tick,row["point"],row["basis"])
                next_tick+=PERIOD
        for conn in conns:
            conn.send(origin)
        wait(origin)
        expected_slot=0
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
            projection={"q3":[r[:3] for r in items],"q4":items}
            if kind=="change":
                other=1-a
                for mode in MODES:
                    if arms[other][mode].receive(sid[a],epoch[a],rev,source_ns,received,projection[mode])!="foreign_binding":
                        raise ValueError("foreign session accepted")
                rejected[other]+=1
            for mode in MODES:
                if arms[a][mode].receive(sid[a],epoch[a],rev,source_ns,received,projection[mode])!="queued":
                    raise ValueError("own complete census rejected")
            reads.append([kind,a,rev,source_ns-origin,received-origin,slot,relative_rows(items,origin)])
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
                    events=[[r[0]-origin,*r[1:]] for r in observed],emitted=spy.sent,suppressed=spy.suppressed,
                    source_history=spy.source_history)




def main(folder):
    if os.getuid()==0:
        raise ValueError("privileged execution is not required")
    folder.mkdir()
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    reg=HERE/"registration.json"
    for fn,pin in json.loads(reg.read_bytes())["files"].items():
        if hashlib.sha256((HERE/fn).read_bytes()).hexdigest()!=pin:
            raise ValueError("registered source differs")
    for group in range(GROUPS):
        with tempfile.TemporaryDirectory() as temp:
            record=group_capture(Path(temp),group)
        record["registration_sha256"]=hashlib.sha256(reg.read_bytes()).hexdigest()
        record["boot_sha256"]=hashlib.sha256(boot.encode()).hexdigest()
        with gzip.open(folder/f"g{group:02d}.json.gz","xb") as f:
            f.write(json.dumps(record,separators=(",",":"),allow_nan=False).encode())
        print(group,flush=True)


if __name__=="__main__":
    main(Path(sys.argv[1]))
