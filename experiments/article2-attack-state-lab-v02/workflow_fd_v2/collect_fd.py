"""Ordinary Linux workflow collection with independent process descriptor observation."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import threading
import time
import uuid

from positions import Reading, fdinfo

CLOCK = "CLOCK_MONOTONIC"
NOW = time.monotonic_ns
MS = 1_000_000
HERE = Path(__file__).resolve().parent
BOOT = Path("/proc/sys/kernel/random/boot_id")
OFFSETS = [i * MS for i in range(15, 316, 15)]


def save(path, value):
    with path.open("x", encoding="utf-8") as out:
        json.dump(value, out, separators=(",", ":"), allow_nan=False)
        out.flush()
        os.fsync(out.fileno())


def load(path):
    return json.loads(path.read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def start_ticks(pid):
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])


def wait_until(target):
    remaining = target - NOW()
    if remaining > 0:
        time.sleep(remaining / 1e9)


def register(root):
    root.mkdir(exist_ok=False)
    (root / "fixture").mkdir()
    (root / "fixture" / "directory").mkdir()
    for i in range(8):
        (root / "fixture" / "directory" / str(i)).write_text(str(i))
    (root / "fixture" / "blocks").write_bytes(bytes(range(128))*16)
    groups, roster = [], {}
    for g in range(-1,52):
        rng = random.Random(974213 + g)
        cards = [(a,b,high) for a in range(2) for b in range(2) for high in range(2)]
        rng.shuffle(cards)
        split = "QUAL" if g == -1 else "TRAIN" if g < 12 else "CALIBRATION" if g < 20 else "POLICY" if g < 32 else "TEST"
        sessions = []
        for a,b,high in cards:
            sid = uuid.uuid4().hex
            sessions.append({"sid":sid,"tick_offsets_ns":OFFSETS})
            card = {"high":high, "withhold_B_end":g % 8 == 7 and bool(a*b) and not high}
            for k,present in (("A",a),("B",b)):
                card[k] = {"present":bool(present), "start_ms":rng.randint(47,76),
                           "duration_ms":50 if (g+high+(k=="B"))%2==0 else 165,
                           "metadata_twin":bool(not present and g%4==0),
                           "postread_twin":bool(not present and g%4==2),
                           "extra_ms":rng.sample(range(21,287), 3 if high else 1)}
            roster[sid] = card
        groups.append({"group":g,"split":split,"sessions":sessions})
    save(root/"roster.json",roster)
    files = ("collect_fd.py","positions.py","protocol.json")
    save(root/"registration.json",{"run_id":str(uuid.uuid4()),"groups":groups,"profile":"W5-linux-process-fd-position-v2",
        "boot":BOOT.read_text().strip(),"clock":CLOCK,"wall_registered_ns":time.time_ns(),
        "registered_ns":NOW(),"protocol_sha256":digest(HERE/"protocol.json"),
        "code_sha256":{n:digest(HERE/n) for n in files},"roster_sha256":digest(root/"roster.json")})


def resources(root):
    return {"A":str(root/"fixture"/"directory"),"B":str(root/"fixture"/"blocks")}


def worker(root, sid, archive):
    """Owns the ordinary tasks and writes private physical call boundaries."""
    plan = load(root/"roster.json")[sid]
    paths = resources(root)
    print("READY",flush=True)
    origin = int(sys.stdin.readline())
    mutex = threading.Lock()
    truth = {"A":[], "B":[]}
    checks = {"A":0, "B":0}
    def marker(k, kind, value):
        with mutex:
            with archive.open("a", encoding="utf-8") as out:
                out.write(json.dumps([sid,k,kind,value])+"\n")
                out.flush()
                os.fsync(out.fileno())

    def callback(k, when):
        wait_until(when)
        with Reading(paths[k], k == "A") as reader:
            reader.page()

    def body(k, start, duration, spec, begin_lower):
        begin_upper = NOW()
        if spec["present"]:
            marker(k,"BEGIN",[begin_lower,begin_upper])
        with Reading(paths[k], k == "A") as reader:
            for index, delay in enumerate((0,duration//2,duration-2*MS)):
                wait_until(start+delay)
                if spec["present"]:
                    reader.page()
                    checks[k] += 1
                elif spec["postread_twin"] and index == 0:
                    # A completed one-page callback lends its handle to an idle holder.
                    reader.page()
                else:
                    os.fstat(reader.fd)
            wait_until(start+duration)
        return begin_upper,NOW()

    def task(k):
        spec = plan[k]
        start = origin+spec["start_ms"]*MS
        duration = spec["duration_ms"]*MS
        if spec["present"] or spec["metadata_twin"] or spec["postread_twin"]:
            wait_until(start)
            bl = NOW()
            bu,el = body(k,start,duration,spec,bl)
            eu = NOW()
            if spec["present"]:
                missing = k=="B" and plan["withhold_B_end"]
                if not missing:
                    marker(k,"END",[el,eu])
                truth[k].append([bl,bu,None if missing else el,None if missing else eu])
        if not (spec["present"] or spec["metadata_twin"] or spec["postread_twin"]):
            for delay in (0,duration//2,duration-2*MS):
                callback(k,start+delay)

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        futures = []
        for k in ("A","B"):
            futures.append(pool.submit(task,k))
            if plan[k]["metadata_twin"] or plan[k]["postread_twin"]:
                start = origin + plan[k]["start_ms"] * MS
                dur = plan[k]["duration_ms"] * MS
                pauses = (dur//2,dur-2*MS) if plan[k]["postread_twin"] else (0,dur//2,dur-2*MS)
                for delay in pauses:
                    futures.append(pool.submit(callback,k,start+delay))
            for delay in plan[k]["extra_ms"]:
                futures.append(pool.submit(callback,k,origin+delay*MS))
        for item in futures:
            item.result()
    wait_until(origin+345*MS)
    controls={k:"registered" if plan[k]["present"] else "metadata_twin" if plan[k]["metadata_twin"] else "postread_twin" if plan[k]["postread_twin"] else "callbacks" for k in ("A","B")}
    print(json.dumps({"sid":sid,"truth":truth,"operations":checks,"background_controls":controls,"roster_complete":True}),flush=True)


def sample(pid, pid_start, paths, identities):
    lower = NOW()
    counts = dict.fromkeys(paths.values(),0)
    progressed = dict.fromkeys(paths.values(),0)
    try:
        if start_ticks(pid) != pid_start:
            raise ValueError("pid generation changed")
        directory = Path(f"/proc/{pid}/fd")
        for entry in directory.iterdir():
            path = os.readlink(entry)
            if path in counts:
                position, inode = fdinfo(pid, entry.name)
                current = entry.stat()
                if (current.st_dev,current.st_ino) != identities[path] or inode != current.st_ino:
                    raise ValueError("fixture generation changed")
                if os.readlink(entry) != path or position < 0:
                    raise ValueError("inconsistent descriptor observation")
                counts[path] += 1
                progressed[path] += int(position > 0)
        if start_ticks(pid) != pid_start:
            raise ValueError("pid generation changed")
        row = dict(a=counts[paths["A"]],b=counts[paths["B"]],
                   a_progress=progressed[paths["A"]],b_progress=progressed[paths["B"]],ok=True)
    except (OSError,ValueError) as exc:
        row = dict(a=None,b=None,a_progress=None,b_progress=None,ok=False,error=type(exc).__name__)
    row.update(lower_ns=lower, received_ns=NOW())
    return row


def session(root, directory, entry):
    sid=entry["sid"]
    path=directory/(sid+".lifecycle.jsonl")
    path.touch(exist_ok=False)
    args=[sys.executable,"-B",str(HERE/"collect_fd.py"),"worker",str(root),sid,str(path)]
    with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
        if proc.stdout.readline().strip()!="READY":
            raise ValueError("worker unavailable")
        epoch=start_ticks(proc.pid)
        origin=NOW()+25*MS
        proc.stdin.write(str(origin)+"\n")
        proc.stdin.flush()
        acquired=[]
        slot=0
        paths=resources(root)
        identities={}
        for path in paths.values():
            info = os.stat(path)
            identities[path] = (info.st_dev, info.st_ino)
        while slot*4<=320:
            wait_until(origin+slot*4*MS)
            observed_slot=max(slot,(NOW()-origin)//(4*MS))
            acquired.append(dict(slot=observed_slot,**sample(proc.pid,epoch,paths,identities)))
            slot=observed_slot+1
        raw=proc.stdout.readline()
        if proc.wait(timeout=10) or not raw:
            raise ValueError("worker incomplete")
    truth=json.loads(raw)
    src=dict(sid=sid,pid=proc.pid,pid_start=epoch,origin_ns=origin,ticks=[origin+i for i in OFFSETS],
             samples=acquired,nominal_poll_slots=81)
    return src,truth


def group_run(root, group):
    reg=load(root/"registration.json")
    assert reg["boot"]==BOOT.read_text().strip()
    assert digest(root/"roster.json")==reg["roster_sha256"]
    assert all(digest(HERE/n)==h for n,h in reg["code_sha256"].items())
    entry=next(g for g in reg["groups"] if g["group"]==group)
    directory=root/(f"g{group:03d}" if group>=0 else "qual")
    directory.mkdir()
    t0=NOW()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        outputs=list(pool.map(lambda s:session(root,directory,s),entry["sessions"]))
    data=dict(group=group,split=entry["split"],run_id=reg["run_id"],clock=CLOCK,
              boot=reg["boot"],started_ns=t0,finished_ns=NOW())
    for i,name in enumerate(("source","truth")):
        save(directory/(name+".json"),dict(data,sessions=[out[i] for out in outputs]))
    files={p.name:digest(p) for p in directory.iterdir() if p.is_file()}
    save(directory/"manifest.json",dict(group=group,split=entry["split"],run_id=reg["run_id"],files=files))


if __name__=="__main__":
    phase=sys.argv[1]
    root=Path(sys.argv[2]).resolve()
    if phase=="register":
        register(root)
    elif phase=="worker":
        worker(root,sys.argv[3],Path(sys.argv[4]))
    elif phase=="group":
        group_run(root,int(sys.argv[3]))
    elif phase in ("dev","test"):
        groups=range(32) if phase=="dev" else range(32,52)
        if phase=="test" and not (root/"decision-seal.json").is_file():
            raise ValueError("require active model and policy freeze before test")
        for g in groups:
            subprocess.run([sys.executable,"-B",str(HERE/"collect_fd.py"),"group",str(root),str(g)],check=True)
    else:
        raise ValueError("unknown phase")
