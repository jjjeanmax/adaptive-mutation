"""One registered cohort of new physical caller, source and receiver measurements."""
import argparse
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
from workflow_queue_admission.live import (ClientEndpoint, Station, Observation, clock,
                                           relative_rows, receiver)
from workflow_queue_admission.method import Session as Admission
from workflow_queue_lineage.workload import GROUPS, HORIZON, MS, PERIOD, wait
from workflow_queue_admission_fit.workload import caller, SPLITS


def group_capture(base, split, group, frozen):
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
            p=ctx.Process(target=caller,args=(child,ep.address,split,group,a))
            p.start()
            child.close()
            conn.recv()  # caller readiness only; PID remains outside estimator input
            actors.append(p);conns.append(conn)
        origin=clock()+50*MS
        spy.origin=origin
        arms=[{"q4":Admission(sid[a],epoch[a])} for a in range(2)]
        if frozen is not None:
            from workflow_queue_admission_fit.model import Session as Fitted
            for a in range(2):
                arms[a]["fit"]=Fitted(sid[a],epoch[a],frozen)
        modes=tuple(arms[0])
        def publish(actor,mode,t,row):
            point=row["point"]
            message=[actor,mode,t-origin,clock()-origin,point["A"],point["B"],row["basis"]]
            if mode=="fit":
                message.append(row["probability"])
            send.send(json.dumps(message,separators=(",",":"),allow_nan=False).encode())
        next_tick=origin+PERIOD
        def advance(now):
            nonlocal next_tick
            while next_tick<=now and next_tick<=origin+HORIZON:
                for a in range(2):
                    for mode in modes:
                        row=arms[a][mode].decide(next_tick)
                        publish(a,mode,next_tick,row)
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
            if kind=="change":
                other=1-a
                for mode in modes:
                    if arms[other][mode].receive(sid[a],epoch[a],rev,source_ns,received,items)!="foreign_binding":
                        raise ValueError("foreign session accepted")
                rejected[other]+=1
            for mode in modes:
                if arms[a][mode].receive(sid[a],epoch[a],rev,source_ns,received,items)!="queued":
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
        return dict(split=split,group=group,sid=sid,epoch=epoch,calls=calls,reads=reads,foreign_rejected=rejected,
                    events=[[r[0]-origin,*r[1:]] for r in observed],emitted=spy.sent,suppressed=spy.suppressed,
                    source_history=spy.source_history)




def main(folder, split, frozen_sha):
    if os.getuid()==0:
        raise ValueError("run as an ordinary account")
    if (split=="TEST") != (frozen_sha is not None):
        raise ValueError("TEST requires a frozen model hash, development receives no model")
    frozen=None
    if frozen_sha:
        frozen_bytes=(HERE/"frozen.json").read_bytes()
        if hashlib.sha256(frozen_bytes).hexdigest()!=frozen_sha:
            raise ValueError("frozen weights hash mismatch")
        frozen=json.loads(frozen_bytes)
    folder.mkdir()
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    reg=HERE/"registration.json"
    for fn,pin in json.loads(reg.read_bytes())["files"].items():
        if hashlib.sha256((HERE/fn).read_bytes()).hexdigest()!=pin:
            raise ValueError("registered source differs")
    for group in range(GROUPS):
        begin_utc_ns=time.time_ns()
        with tempfile.TemporaryDirectory() as temp:
            record=group_capture(Path(temp),split,group,frozen)
        record["bracket_utc_ns"]=[begin_utc_ns,time.time_ns()]
        record["frozen_sha256"]=frozen_sha
        record["registration_sha256"]=hashlib.sha256(reg.read_bytes()).hexdigest()
        record["boot_sha256"]=hashlib.sha256(boot.encode()).hexdigest()
        with gzip.open(folder/f"g{group:02d}.json.gz","xb") as f:
            f.write(json.dumps(record,separators=(",",":"),allow_nan=False).encode())
        print(group,flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("folder",type=Path)
    parser.add_argument("split",choices=SPLITS)
    parser.add_argument("--frozen-sha")
    args=parser.parse_args()
    main(args.folder,args.split,args.frozen_sha)
