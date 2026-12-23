"""One prospective local series. Never overwrite an earlier observation."""
from hashlib import sha256
import io
import json
from pathlib import Path
import random
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "handoff44"
sys.path.insert(0, str(OLD))
import measure as old
from measure import NOW, UNIT, LIMIT, cmd, hand

STATES = ("active", "reported", "gap", "silent", "expired")
FILES = (HERE / "PLAN.md", HERE / "run.py", OLD / "measure.py", OLD / "worker.py",
         OLD / "lease.py", Path(hand.__file__), Path(old.data.__file__), Path(cmd.__file__))


def digest(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def trial(proc, phase, state):
    proc.stdin.write(b"unit\n")
    proc.stdin.flush()
    ready = int(proc.stdout.readline())
    epoch = NOW() - 8*UNIT
    tick = epoch + 10*UNIT
    end = tick + (UNIT//2 if state == "expired" else 10*UNIT)
    key = cmd.KEY
    roster = [dict(cmd.binding_fields(key), origin_ns=epoch, period_ns=10*UNIT,
                   tick_count=1, end_ns=end)]
    tee = hand.Tee(old.CLOCK)
    guard = cmd.c.CommandCohort([key], old.SOURCES, old.POLICY, *old.SERVICE)
    name = key[-1]
    command = ("op-"+name+"-1", 1, name+"-1-invocation", name+"-1-job", name+"-1-process", "call-1-0")
    lease = old.SingleUse(key[:5], name, command, proc)
    witness = None
    for _, record in old.data.series(phase):
        if record["source_id"] == cmd.SOURCE:
            witness = tuple(record["body"][k] for k in
                            ("operation_id", "operation_version", "root", "job", "process", "tx"))
        if not tee.register(json.dumps(old.fixture(record, epoch))):
            raise ValueError("unexpected loss")
    issued = next(cmd.c.live(roster, old.SOURCES, tee.issuer, old.POLICY, *old.SERVICE))
    pin = hand.decision_digest(issued)
    raw = (json.dumps(issued) + "\n").encode()
    finished = None
    if state in ("reported", "gap", "silent"):
        finished = old.release(proc)
        exited = NOW()
        if state == "reported":
            msg = old.fixture(cmd.capture(ref="end", active=False, asof_ns=10), epoch)
            msg["body"]["asof_ns"] = finished
            if not tee.register(json.dumps(msg)):
                raise ValueError("completion registration failed")
        if state == "gap":
            tee.register(failure="known_gap")
    pending = list(tee.recipient.pending)
    delay = issued["issued_ns"] + UNIT - NOW()
    if delay > 0:
        time.sleep(delay / 1e9)
    row, = hand.receive(io.BytesIO(raw), roster, guard, tee.recipient, "local-recipient", LIMIT)
    retained, checked = lease.verify(row, pin, witness, proc, NOW)
    negative = [lease.verify(row, pin, witness, obj, NOW)[0] for obj in (None, object())]
    if finished is None:
        finished = old.release(proc)
        exited = NOW()
    return dict(phase=phase, state=state, ready=ready, finished=finished, exited=exited,
                roster=roster, pending=pending, failure=tee.recipient.failure, issued=issued,
                response=row, retained=retained, final=checked, negative=negative)


def main():
    if sys.platform != "win32" or not sys.flags.no_site:
        raise RuntimeError("run in isolated Windows Python with -B -S")
    cases = [(q, s) for q in cmd.ALL for s in STATES]*6
    random.Random(6901).shuffle(cases)
    plan = dict(code="c95d6945b3499f885432693059be0b39e0ac4103",
                python=sys.version.split()[0], clock=time.get_clock_info("perf_counter").implementation,
                cases=cases, sha256_lf={f.name: digest(f) for f in FILES})
    if plan["sha256_lf"]["PLAN.md"] != "e4fce686d52a995b52d48cb615844860771720a8dfa2e6512b441a60a6797259":
        raise ValueError("different plan")
    with (HERE/"protocol.json").open("xb") as target:
        target.write(json.dumps(plan, sort_keys=True).encode()+b"\n")
    with (HERE/"records.jsonl").open("xb") as target:
        for i, (q,s) in enumerate(cases):
            try:
                with subprocess.Popen([sys.executable, "-I", "-B", "-S", str(OLD/"worker.py")],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        creationflags=subprocess.CREATE_NO_WINDOW) as proc:
                    try:
                        record = trial(proc, q, s)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait()
            except Exception:
                target.write(json.dumps(dict(index=i,phase=q,state=s,incomplete=True)).encode()+b"\n")
                raise
            target.write(json.dumps(dict(index=i, **record), sort_keys=True).encode()+b"\n")
            target.flush()
    print("sealed", len(cases), digest(HERE/"records.jsonl"))


if __name__ == "__main__":
    main()
