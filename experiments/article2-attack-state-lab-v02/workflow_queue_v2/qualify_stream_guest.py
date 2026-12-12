"""Use the public NDJSON stream entry point with real scoped queue reads on an enrolled Linux guest."""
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

from stream_qualification_workload import drive


HERE=Path(__file__).resolve().parent
NOW=time.monotonic_ns
CONTRACT_FILES=("stream.py","runtime.py","queue_base_runtime.py","wq2-model.json","wq2-policy.json",
                "scheduler.py","positions.py","stream_qualification_workload.py","qualify_stream_guest.py")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path,data):
    with path.open("x",encoding="utf-8",newline="\n") as out:
        json.dump(data,out,sort_keys=True,allow_nan=False)
        out.write("\n")


def run(output):
    if os.getuid()==0 or Path("/etc/hostname").read_text().strip()!="DMZ":
        raise ValueError("use the ordinary enrolled DMZ user")
    output.mkdir(mode=0o700)
    run_id=str(uuid.uuid4())
    sid=uuid.uuid4().hex
    bootpath=Path("/proc/sys/kernel/random/boot_id")
    boot=bootpath.read_text().strip()
    pid=os.getpid()
    start=int(Path("/proc/self/stat").read_text().rsplit(")",1)[1].split()[19])
    args=[sys.executable,"-B",str(HERE/"stream.py"),"--model",str(HERE/"wq2-model.json"),
          "--policy",str(HERE/"wq2-policy.json"),"--run-id",run_id,"--group","32",
          "--sid",sid,"--boot",boot,"--pid",str(pid),"--pid-start",str(start)]
    with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          text=True,bufsize=1) as proc:
        ready_line=proc.stdout.readline()
        if not ready_line:
            raise RuntimeError("no consumer ready: "+proc.stderr.read(1800))
        ready=json.loads(ready_line)
        binding=ready["binding"]
        if ready["type"]!="ready" or binding[:7]!=[run_id,32,sid,boot,"CLOCK_MONOTONIC",pid,start]:
            raise ValueError("consumer ready identity")
        observed=[]
        errors=[]
        def listen():
            try:
                for line in proc.stdout:
                    receipt=NOW()
                    observed.append({"observer_receive_ns":receipt,"event":json.loads(line)})
            except BaseException as exc:
                errors.append(repr(exc))
        listener=threading.Thread(target=listen)
        listener.start()
        emit_times=[]
        def emit(row):
            envelope={"type":"sample","binding":binding,"sample":row}
            before=NOW()
            proc.stdin.write(json.dumps(envelope,separators=(",",":"))+"\n")
            proc.stdin.flush()
            emit_times.append([row["slot"],before,NOW()])
        try:
            with tempfile.TemporaryDirectory(dir=HERE,prefix="disposable-io-") as fixture:
                physical=drive(Path(fixture),sid,binding[7],emit)
            stop_before=NOW()
            proc.stdin.write(json.dumps({"type":"stop","binding":binding})+"\n")
            proc.stdin.flush()
            stop_sent=NOW()
            # Keep stdin open until the service exits. An explicit stop must be sufficient.
            rc=proc.wait(timeout=3)
            listener.join(timeout=3)
            if rc or errors or listener.is_alive():
                raise ValueError("consumer clean shutdown failed")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=2)
    boot_after=bootpath.read_text().strip()
    if boot!=boot_after or not observed or observed[-1]["event"].get("type")!="stopped":
        raise ValueError("incomplete bounded guest observation")
    save(output/"observations.json",{"ready":ready,"events":observed})
    save(output/"inputs.json",{"fixture_timing":"Intentional startup silence for 0.4s; close real socket peer at 2s; "
         "send its actual Linux transport failure once; silent until a new connection after 3.6s. "
         "Through 6s, real 24 target and 24 foreign three-page directory/file tasks. No ground-truth labels.",
         "binding":binding,"actual_stdin_emit_brackets":emit_times,"source":physical})
    save(output/"receipt.json",{"schema":"ordinary_queue_continuous_operational_qualification/1",
         "clock":"CLOCK_MONOTONIC","boot_id":boot,"boot_stable":boot==boot_after,"uid":os.getuid(),
         "producer_pid":pid,"producer_start_ticks":start,"consumer_pid":proc.pid,
         "implementation_sha256":{n:digest(HERE/n) for n in CONTRACT_FILES},
         "source_receipts_sha256":digest(output/"inputs.json"),"consumer_receipts_sha256":digest(output/"observations.json"),
         "stop_written_bracket":[stop_before,stop_sent],"exit_status":rc,"separate_receiver_receipts":True})


if __name__=="__main__":
    os.umask(0o077)
    run(Path(sys.argv[1]).resolve())
