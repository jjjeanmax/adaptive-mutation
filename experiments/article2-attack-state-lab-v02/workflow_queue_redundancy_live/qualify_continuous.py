"""Short operational CLI smoke after more than 350 registered intervals (no accuracy endpoint)."""
import concurrent.futures
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from live import BoundReader, Station, wait_until
from selector import NOW, stream

HERE=Path(__file__).resolve().parent
PERIOD=stream.PERIOD_NS
MS=1_000_000


def smoke():
    if os.getuid()==0 or Path("/etc/hostname").read_text().strip()!="DMZ":
        raise ValueError("use the registered benign host/user")
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    pid=os.getpid()
    start=int(Path("/proc/self/stat").read_text().rsplit(")",1)[1].split()[19])
    epoch=uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="queue-reopen-") as directory:
        blocks=Path(directory)/"blocks"
        blocks.write_bytes(bytes(range(128))*8)
        station=Station({"B":blocks})
        link=BoundReader(station,0,epoch)
        argv=[sys.executable,"-B",str(HERE/"continuous.py"),"--run-id",uuid.uuid4().hex,"--group","0",
              "--sid",uuid.uuid4().hex,"--pid",str(pid),"--pid-start",str(start),"--source-sid","0","--epoch",epoch]
        with subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1) as sub:
            ready=json.loads(sub.stdout.readline())
            binding=ready["binding"]
            origin=binding[-1]
            assert tuple(binding[3:7])==(boot,"CLOCK_MONOTONIC",pid,start)
            events=[]
            def receive():
                for line in sub.stdout:
                    arrived=NOW()
                    d=json.loads(line)
                    if d["type"]=="decision":
                        events.append([d["mode"],(d["tick_ns"]-origin)//PERIOD,arrived-d["tick_ns"],d["reason"],d["point"]])
                    elif d["type"]=="receipt_status":
                        assert type(d["status"]) is str
            reader=threading.Thread(target=receive)
            reader.start()
            def send(body):
                sub.stdin.write(json.dumps({**body,"binding":binding})+"\n")
                sub.stdin.flush()
            samples=0
            try:
                # The waiting process and independent producer are genuinely silent for 351 complete ticks.
                wait_until(origin+351*PERIOD+MS)
                now=NOW()
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as p:
                    work=p.submit(station.submit,0,"B",[now+10*MS,now+90*MS,now+185*MS])
                    for slot in range(52):
                        wait_until(now+slot*4*MS)
                        actual=link.read_bound(slot,origin)
                        actual[0]+=origin
                        actual[1]+=origin
                        send({"type":"sample","slot":slot,"channel":"primary","receipt":actual})
                        samples+=1
                    assert work.result()==3
                wait_until(origin+367*PERIOD+MS)
                send({"type":"stop"})
                code=sub.wait(timeout=4)
                reader.join(2)
                if code or reader.is_alive():
                    raise ValueError("stopped CLI did not finish")
            finally:
                link.close()
                station.close()
                if sub.poll() is None:
                    sub.terminate()
                    sub.wait(2)
    stats={}
    for mode in ("primary","dual"):
        rows=[e for e in events if e[0]==mode]
        assert [e[1] for e in rows]==list(range(1,rows[-1][1]+1))
        assert len(rows)>=367 and all(e[3] is not None for e in rows[:351])
        assert any(e[3] is None and e[4]["B"] for e in rows[351:])
        stats[mode]={"n":len(rows),"after_350":len(rows)-350,"fresh":sum(e[3] is None for e in rows),
                     "late_at_outer_consumer":sum(e[2]>PERIOD for e in rows),"max_arrival_lag_ns":max(e[2] for e in rows)}
    return {"scope":"actual constant-rate Linux CLI; initial missing telemetry, then one real ordinary three-page file request; technical only",
            "boot_sha256":hashlib.sha256((boot+"\n").encode()).hexdigest(),"hashes":{f:hashlib.sha256((HERE/f).read_bytes()).hexdigest()
                  for f in ("continuous.py","selector.py","qualify_continuous.py")},"registered_guard_ticks":367,
            "primary_actual_polls":samples,"events":events,"technical":stats}


if __name__=="__main__":
    os.umask(0o077)
    with gzip.open(sys.argv[1],"xb") as f:
        f.write((json.dumps(smoke(),separators=(",",":"))+"\n").encode())
