"""Live benchmark for the bound path selector, with a different process receiving its reports."""
import contextlib
import gzip
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import socket
import sys
import tempfile
import uuid

from selector import FINAL_TICK, NOW, ParallelEstimator, stream
from workflow_queue_redundancy.capture import ClientEndpoint, Observer, Station, caller, wait_until, MS

HERE=Path(__file__).resolve().parent
PHASES=("ordinary","primary_cut","both_cut","reserve_binding_mismatch","restored")


class BoundReader(Observer):
    def __init__(self,stat,actor,epoch):
        self.epoch=epoch
        super().__init__(stat,actor)

    def serve(self):
        while True:
            msg=self.server.recv(96)
            if msg==b"close":
                return
            counts=self.station.census(self.bound_actor)
            self.server.send(json.dumps([int(msg),self.bound_actor,self.epoch,
                                         *[counts[f] for f in ("a","b","a_depth","b_depth")]]).encode())

    def read_bound(self,slot,origin):
        row=self.sample(slot,origin)
        if row[2]:
            row.append(None)
        return row


def observer_process(peer, output):
    """Receive physical local datagrams without accessing the oracle or primary samples."""
    data=[]
    while True:
        body=peer.recv(1200)
        arrived=NOW()
        if body==b"stop":
            break
        data.append([arrived,*json.loads(body)])
    output.send((os.getpid(), data))
    output.close()
    peer.close()


def publish(sock,actor,origin):
    def emit(mode,row):
        issued=NOW()-origin
        body=[actor,mode,row["tick_ns"]-origin,issued,row["point"]["A"],row["point"]["B"],row["reason"],
              row["age_ns"],row["measured_probability"]["A"],row["measured_probability"]["B"]]
        sock.send(json.dumps(body,separators=(",",":")).encode())
    return emit


def collect(directory):
    statdir=directory/"dir"
    statdir.mkdir()
    for i in range(10):
        (statdir/str(i)).write_text(str(i))
    blocks=directory/"blocks"
    blocks.write_bytes(bytes(range(128))*16)
    world=Station({"A":statdir,"B":blocks})
    q=HERE.parent/"workflow_queue_v2"/"measured"
    sealed=stream.runtime.load_model(q/"wq2-model.json",stream.MODEL_SHA,q/"wq2-policy.json",stream.POLICY_SHA)
    ctx=multiprocessing.get_context("spawn")
    bootp=Path("/proc/sys/kernel/random/boot_id")
    boot=bootp.read_text().strip()
    run=uuid.uuid4().hex
    with contextlib.ExitStack() as clean:
        clean.callback(world.close)
        sender,receiver=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
        clean.callback(sender.close)
        out,write=ctx.Pipe(duplex=False)
        clean.callback(out.close)
        recipient=ctx.Process(target=observer_process,args=(receiver,write))
        recipient.start()
        receiver.close()
        write.close()
        actors, conns, identities, channels=[],[],[],[]
        for actor in range(2):
            ep=ClientEndpoint(directory/str(actor),world,actor)
            clean.callback(ep.close)
            parent,child=ctx.Pipe()
            clean.callback(parent.close)
            p=ctx.Process(target=caller,args=(child,actor,ep.address))
            p.start()
            child.close()
            actors.append(p)
            conns.append(parent)
            identities.append(parent.recv())
        sids=[uuid.uuid4().hex for _ in actors]
        epochs=[hashlib.sha256(f"{run}/{boot}/{s}/{pid}/{start}".encode()).hexdigest()[:20]
                for s,(pid,start) in zip(sids,identities)]
        for actor in range(2):
            pair=[BoundReader(world,actor,epochs[actor]) for _ in range(2)]
            channels.append(pair)
            for link in pair:
                clean.callback(link.close)
        origin=NOW()+120*MS
        engines=[ParallelEstimator(sealed,(run,0,sids[actor],boot,"CLOCK_MONOTONIC",pid,start,origin),
                                   (actor,epochs[actor]),publish(sender,actor,origin))
                 for actor,(pid,start) in enumerate(identities)]
        for conn in conns:
            conn.send(origin)
        physical,boundaries=[],[]
        slot=0
        phase=-1
        while slot*4*MS<FINAL_TICK:
            wait_until(origin+slot*4*MS)
            elapsed=NOW()-origin
            if elapsed>=FINAL_TICK:
                break
            slot=max(slot,elapsed//(4*MS))
            current=elapsed//(1050*MS)
            if phase!=current:
                if current!=phase+1:
                    raise ValueError("entire phase unavailable")
                begin=NOW()-origin
                for actor,pair in enumerate(channels):
                    if current in (1,2):
                        pair[current-1].cut()
                    if current in (3,4):
                        for k in ([1] if current==3 else [0,1]):
                            pair[k].close()
                            sid,ep=actor,epochs[actor]
                            if current==3:
                                if actor==0:
                                    sid,ep=1,epochs[1]
                                else:
                                    ep=hashlib.sha256((ep+"/retired").encode()).hexdigest()[:20]
                            pair[k]=BoundReader(world,sid,ep)
                            clean.callback(pair[k].close)
                boundaries.append([PHASES[current],begin,NOW()-origin])
                phase=current
            for actor,(p,r) in enumerate(channels):
                engine=engines[actor]
                primary=p.read_bound(slot,origin)
                match=engine.primary(slot,primary)
                reserve=r.read_bound(slot,origin)
                engine.backup(slot,reserve,match)
                physical.append([actor,slot,primary,reserve])
                engine.advance()
            slot+=1
        wait_until(origin+FINAL_TICK)
        for engine in engines:
            engine.advance()
        sender.send(b"stop")
        receiver_pid,events=out.recv()
        recipient.join(3)
        calls=[row for conn in conns for row in conn.recv()]
        for p in actors:
            p.join(3)
        if any(p.exitcode!=0 for p in [recipient,*actors]) or bootp.read_text().strip()!=boot:
            raise RuntimeError("incomplete or changed process domain")
        if len(set([os.getpid(),receiver_pid,*[id_[0] for id_ in identities]]))!=4:
            raise ValueError("estimator, receiver and callers must have separate processes")
    for event in events:
        event[0]-=origin
    return {"clock":"CLOCK_MONOTONIC","unprivileged":os.getuid()!=0,"external_receiver":True,
            "boot_sha256":hashlib.sha256((boot+"\n").encode()).hexdigest(),
            "process_sha256":[hashlib.sha256(f"{run}/{v}".encode()).hexdigest() for v in [os.getpid(),receiver_pid,*identities]],
            "epochs":epochs,"phase_brackets_ns":boundaries,"receipts":physical,
            "dispatches":[e.dispatches for e in engines],"external_events":events,"calls":calls}


if __name__=="__main__":
    os.umask(0o077)
    if os.getuid()==0 or Path("/etc/hostname").read_text().strip()!="DMZ":
        raise ValueError("registered host/user scope")
    with tempfile.TemporaryDirectory(prefix="queue-path-live-") as root:
        data=collect(Path(root))
    with gzip.open(sys.argv[1],"xb") as f:
        f.write((json.dumps(data,separators=(",",":"))+"\n").encode())
