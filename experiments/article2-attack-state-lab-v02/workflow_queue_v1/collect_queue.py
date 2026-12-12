"""Owned ordinary-work queue, independent caller receipts, separate live sampling process."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import socket
import subprocess
import sys
import threading
import time
import uuid

from positions import Reading
from scheduler import Station

HERE=Path(__file__).resolve().parent
BOOT=Path("/proc/sys/kernel/random/boot_id")
NOW=time.monotonic_ns
MS=1_000_000
CLOCK="CLOCK_MONOTONIC"
PROFILE="operational_queue/v1"
OFFSETS=[i*MS for i in range(15,316,15)]
FILES=("collect_queue.py","scheduler.py","positions.py","protocol.json")


def save(path,data):
    with path.open("x",encoding="utf-8") as stream:
        json.dump(data,stream,separators=(",",":"),allow_nan=False)
        stream.flush()
        os.fsync(stream.fileno())


def load(path):
    return json.loads(path.read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wait(at):
    seconds=(at-NOW())/1e9
    if seconds>0:
        time.sleep(seconds)


def register(root):
    root.mkdir(mode=0o700)
    fixture=root/"fixture"
    fixture.mkdir()
    directory=fixture/"directory"
    directory.mkdir()
    for i in range(8):
        (directory/str(i)).write_text(str(i))
    (fixture/"blocks").write_bytes(bytes(range(128))*16)
    seed=secrets.randbits(256)
    save(root/"seed.json",{"seed":seed})
    groups, roster=[],{}
    for g in range(-1,52):
        rng=random.Random(seed+g)
        cards=[(a,b,h) for a in range(2) for b in range(2) for h in range(2)]
        rng.shuffle(cards)
        sessions=[]
        for a,b,high in cards:
            sid=uuid.uuid4().hex
            sessions.append({"sid":sid,"tick_offsets_ns":OFFSETS})
            card={"high":high,"foreign_sid":uuid.uuid4().hex,
                  "withhold_B_end":g%8==7 and bool(a*b) and not high}
            for k,positive in (("A",a),("B",b)):
                card[k]={"present":bool(positive),"start_ms":rng.randint(47,76),
                    "duration_ms":50 if (g+high+(k=="B"))%2==0 else 165,
                    "control":"registered" if positive and (g+high)%2 else
                        "incidental_batch" if positive else
                        "two_then_one" if g%5==1 else "metadata_twin" if g%4==0 else
                        "postread_twin" if g%4==2 else "callbacks",
                    "second_batch":bool(positive and g%4==3 and high),
                    "extra_ms":rng.sample(range(21,287),3 if high else 1)}
            roster[sid]=card
        split="QUAL" if g<0 else "TRAIN" if g<12 else "CALIBRATION" if g<20 else "POLICY" if g<32 else "TEST"
        groups.append(dict(group=g,split=split,sessions=sessions))
    save(root/"roster.json",roster)
    save(root/"registration.json",dict(run_id=str(uuid.uuid4()),profile=PROFILE,groups=groups,
        boot=BOOT.read_text().strip(),clock=CLOCK,wall_registered_ns=time.time_ns(),registered_ns=NOW(),
        code_sha256={f:digest(HERE/f) for f in FILES},roster_sha256=digest(root/"roster.json"),
        seed_sha256=digest(root/"seed.json"),protocol_sha256=digest(HERE/"protocol.json")))


def worker(root,sid,folder,channel_fd):
    plan=load(root/"roster.json")[sid]
    paths={"A":root/"fixture"/"directory","B":root/"fixture"/"blocks"}
    station=Station(paths)
    lifecycle=folder/(sid+".lifecycle.jsonl")
    calls=folder/(sid+".calls.jsonl")
    lifecycle.touch(exist_ok=False)
    calls.touch(exist_ok=False)
    lock=threading.Lock()
    truth={"A":[],"B":[]}
    checks={"A":0,"B":0}
    receipts=[]
    channel=socket.socket(fileno=channel_fd)

    def telemetry():
        while True:
            try:
                token=channel.recv(1)
                if not token:
                    return
                if token!=b"?":
                    raise ValueError("unknown sampling request")
                snapshot=station.census(sid)
                channel.sendall(json.dumps(snapshot,separators=(",",":")).encode()+b"\n")
            except OSError:
                return

    def append(path,record):
        with path.open("a",encoding="utf-8") as f:
            f.write(json.dumps(record,separators=(",",":"))+"\n")
            f.flush()
            os.fsync(f.fileno())

    def series(actor,k,start,duration,shape,provenance,drop_end=False):
        offsets=(0,duration//2,duration) if shape==3 else (0,duration//2) if shape==2 else (0,)
        wait(start)
        call_id=uuid.uuid4().hex
        is_target=actor==sid and len(offsets)==3
        begin_lower=NOW()
        def external_call():
            # Timestamp every ordinary invocation before admission; flush journals only after return.
            begin_upper=NOW()
            pages=station.submit(actor,k,[start+d for d in offsets])
            return begin_upper,pages,NOW()
        begin_upper,pages,end_lower=external_call()
        end_upper=NOW()
        bracket=[begin_lower,begin_upper,None if drop_end else end_lower,None if drop_end else end_upper]
        with lock:
            if is_target:
                append(lifecycle,[sid,k,"BEGIN",[begin_lower,begin_upper]])
                if not drop_end:
                    append(lifecycle,[sid,k,"END",bracket[-2:]])
                truth[k].append(bracket)
                checks[k]+=pages
            item={"id":call_id,"sid":actor,"code":k,"pages_completed":pages,"requested_pages":len(offsets),
                  "source":provenance,"bounds":bracket}
            append(calls,item)
            receipts.append(item)

    def holder(k,start,duration,postread):
        wait(start)
        with Reading(paths[k],k=="A") as reader:
            if postread:
                reader.page()
            os.fstat(reader.fd)
            wait(start+duration)

    read_thread=threading.Thread(target=telemetry,daemon=True)
    read_thread.start()
    print("READY",flush=True)
    origin=int(sys.stdin.readline())
    with concurrent.futures.ThreadPoolExecutor(max_workers=28) as pool:
        jobs=[]
        for k in ("A","B"):
            spec=plan[k];control=spec["control"]
            start=origin+spec["start_ms"]*MS
            duration=spec["duration_ms"]*MS
            def submit(actor,when,length,pages,role,missing=False):
                jobs.append(pool.submit(series,actor,k,when,length,pages,role,missing))
            if control in ("incidental_batch","registered"):
                submit(sid,start,duration,3,control,k=="B" and plan["withhold_B_end"])
            elif control=="two_then_one":
                submit(sid,start,duration,2,control)
                submit(sid,start+duration,0,1,control)
            else:
                for d in (0,duration//2,duration):
                    submit(sid,start+d,0,1,"matched_singleton")
                if control in ("metadata_twin","postread_twin"):
                    jobs.append(pool.submit(holder,k,start,duration,control=="postread_twin"))
            if spec["second_batch"]:
                submit(sid,start+14*MS,duration,3,"second_ordinary_batch")
            # Genuine competing batch in exactly the same dispatch inventory under another SID.
            submit(plan["foreign_sid"],start+3*MS,duration,3,"foreign_session")
            for d in spec["extra_ms"]:
                submit(sid,origin+d*MS,0,1,"extra_singleton")
        for job in jobs:
            job.result()
    station.close()
    wait(origin+350*MS)
    print(json.dumps(dict(sid=sid,truth=truth,operations=checks,background_controls={
        k:plan[k]["control"] for k in ("A","B")},roster_complete=True,requests=receipts)),flush=True)
    # Keep the observer FD alive during delayed collection rather than reusing a process generation.
    channel.shutdown(socket.SHUT_RDWR)
    channel.close()


def start_ticks(pid):
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()[19])


def session(root,folder,group,entry,reg,permit):
    sid=entry["sid"]
    own,other=socket.socketpair()
    # SOCK_SEQPACKET-like request/response semantics via one outstanding exchange and a newline.
    own.settimeout(.025)
    args=[sys.executable,"-B",str(HERE/"collect_queue.py"),"worker",str(root),sid,str(folder),str(other.fileno())]
    with own,other,subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,
                                      pass_fds=(other.fileno(),)) as proc:
        other.close()
        if proc.stdout.readline().strip()!="READY":
            raise ValueError("worker unavailable")
        generation=start_ticks(proc.pid)
        origin=NOW()+25*MS
        proc.stdin.write(str(origin)+"\n")
        proc.stdin.flush()
        binding=(reg["run_id"],group,sid,reg["boot"],CLOCK,proc.pid,generation,origin)
        issued=[]
        if permit:
            import runtime
            engine=runtime.load_model(root/"wq1-model.json",permit["model_sha256"],root/"wq1-policy.json",permit["policy_sha256"])
            live=engine.enroll(binding,OFFSETS)
        tick_index=0
        slot=0
        samples=[]
        healthy=True
        while slot*4<=320 or tick_index<len(OFFSETS):
            poll_at=origin+slot*4*MS if slot*4<=320 else float("inf")
            tick=origin+OFFSETS[tick_index] if tick_index<len(OFFSETS) else float("inf")
            if tick<=poll_at:
                wait(tick)
                if permit:
                    begin=NOW()
                    decision=live.decide(tick)
                    end=NOW()
                    issued.append(dict(tick_ns=tick,called_ns=begin,issued_ns=end,
                        on_time=end<=tick+15*MS,**decision))
                tick_index+=1
                continue
            wait(poll_at)
            lower=NOW()
            actual_slot=max(slot,(lower-origin)//(4*MS))
            try:
                if not healthy:
                    raise ValueError("observer stream unavailable")
                own.sendall(b"?")
                response=b""
                while not response.endswith(b"\n"):
                    b=own.recv(256)
                    if not b or len(response)+len(b)>256:
                        raise ValueError("bad snapshot")
                    response+=b
                counts=json.loads(response)
                if set(counts)!={"a","b","a_depth","b_depth"}:
                    raise ValueError("unknown queue fields")
                row=dict(ok=True,**counts)
            except (OSError,ValueError) as exc:
                healthy=False
                row=dict(ok=False,a=None,b=None,a_depth=None,b_depth=None,error=type(exc).__name__)
            row.update(lower_ns=lower,received_ns=NOW(),slot=actual_slot)
            samples.append(row)
            if permit:
                live.receive(binding,row)
            slot=actual_slot+1
        raw=proc.stdout.readline()
        if proc.wait(timeout=8) or not raw:
            raise ValueError("incomplete worker")
    return (dict(sid=sid,pid=proc.pid,pid_start=generation,origin_ns=origin,ticks=[origin+i for i in OFFSETS],
                 samples=samples,nominal_poll_slots=81),json.loads(raw),dict(sid=sid,issued=issued))


def group_run(root,group):
    reg=load(root/"registration.json")
    if reg["boot"]!=BOOT.read_text().strip() or digest(root/"roster.json")!=reg["roster_sha256"] or any(
        digest(HERE/n)!=pin for n,pin in reg["code_sha256"].items()):
        raise ValueError("enrollment changed")
    permit=None
    if group>=32:
        permit=load(root/"decision-seal.json")
        if (permit["test_registration_sha256"]!=digest(root/"registration.json") or
                permit["runtime_sha256"]!=digest(HERE/"runtime.py")):
            raise ValueError("missing or changed TEST seal")
    entry=next(g for g in reg["groups"] if g["group"]==group)
    folder=root/(f"g{group:03d}" if group>=0 else "qual")
    folder.mkdir()
    start=NOW()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        sessions=list(pool.map(lambda s:session(root,folder,group,s,reg,permit),entry["sessions"]))
    data=dict(group=group,split=entry["split"],run_id=reg["run_id"],clock=CLOCK,boot=reg["boot"],
              started_ns=start,finished_ns=NOW())
    for i,name in enumerate(("source","truth","live")):
        save(folder/(name+".json"),dict(data,sessions=[s[i] for s in sessions]))
    save(folder/"manifest.json",dict(group=group,split=entry["split"],run_id=reg["run_id"],
             files={p.name:digest(p) for p in folder.iterdir() if p.is_file()}))


if __name__=="__main__":
    os.umask(0o077)
    phase=sys.argv[1]
    root=Path(sys.argv[2]).resolve()
    if phase=="register":
        register(root)
    elif phase=="group":
        group_run(root,int(sys.argv[3]))
    elif phase=="worker":
        worker(root,sys.argv[3],Path(sys.argv[4]),int(sys.argv[5]))
    else:
        raise ValueError("unknown acquisition operation")
