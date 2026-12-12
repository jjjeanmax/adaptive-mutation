"""Observe queue changes under its lock; issue W-Q2 decisions during live ordinary I/O."""
import concurrent.futures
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
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from workflow_queue_redundancy.capture import ClientEndpoint, Station, wait_until
from workflow_queue_v2 import stream
from plan import CODES, FIELDS, GROUPS, HORIZON, MODES, MS, PERIOD, phase, plan

clock = time.monotonic_ns


def caller(connection, endpoint, group, actor):
    connection.send((os.getpid(), int(Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19])))
    origin = connection.recv()

    def perform(job):
        offset, code, delays = job
        message = json.dumps([code, delays]).encode()
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
            peer.settimeout(4)
            peer.connect(endpoint)
            before = clock()
            def invoke():
                entered = clock()
                peer.sendall(message)
                done = int(peer.recv(40))
                return entered, done, clock()
            entered, done, returned = invoke()
            after = clock()
        if done != len(delays):
            raise RuntimeError("incomplete real I/O")
        return [actor, code, done, offset, before-origin, entered-origin, returned-origin, after-origin]

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        jobs = []
        for job in plan(group, actor):
            wait_until(origin + job[0] * MS)
            jobs.append(pool.submit(perform, job))
        connection.send([job.result() for job in jobs])
    connection.close()


def receiver(sock, conn):
    rows = []
    while True:
        buf = sock.recv(2048)
        received = clock()
        if buf == b"stop":
            break
        rows.append([received, *json.loads(buf)])
    conn.send(rows)
    conn.close()
    sock.close()


class Observation:
    def __init__(self, station):
        self.station = station
        self.pipe = queue.Queue()
        self.last = [[0] * 4 for _ in range(2)]
        self.events = [0, 0]
        self.emitted = [0, 0]
        self.suppressed = [0, 0]
        self.origin = None
        self.wake = station.condition.notify_all
        station.condition.notify_all = self.on_change

    def snapshot(self, actor):
        result = self.station.census(actor)
        return [result[field] for field in FIELDS]

    def on_change(self):
        self.wake()
        if self.origin is None:
            return
        for actor in range(2):
            values = self.snapshot(actor)
            if values != self.last[actor]:
                self.last[actor] = values
                self.events[actor] += 1
                observed = clock()
                if phase(observed - self.origin) == "silence":
                    self.suppressed[actor] += 1
                else:
                    self.emitted[actor] += 1
                    self.pipe.put(("change", actor, self.events[actor], observed, values))

    def poll(self, slot):
        with self.station.condition:
            for actor in range(2):
                values = self.snapshot(actor)
                observed = clock()
                if phase(observed - self.origin) != "silence":
                    self.pipe.put(("poll", actor, slot, observed, values))


def group_capture(base, group, sealed, boot):
    statdir = base / "dir"
    statdir.mkdir()
    for i in range(12):
        (statdir / str(i)).write_text(str(i))
    blocks = base / "blocks"
    blocks.write_bytes(bytes(range(128))*24)
    world = Station({"A":statdir, "B":blocks})
    spy = Observation(world)
    ctx = multiprocessing.get_context("spawn")
    with contextlib.ExitStack() as clean:
        clean.callback(world.close)
        source, sink = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        clean.callback(source.close)
        result_conn, result_writer = ctx.Pipe(False)
        clean.callback(result_conn.close)
        observer = ctx.Process(target=receiver, args=(sink, result_writer))
        observer.start()
        sink.close()
        result_writer.close()
        processes, accounts, conns = [], [], []
        for a in range(2):
            endpoint = ClientEndpoint(base / str(a), world, a)
            clean.callback(endpoint.close)
            parent, child = ctx.Pipe()
            clean.callback(parent.close)
            process = ctx.Process(target=caller, args=(child, endpoint.address, group, a))
            process.start()
            child.close()
            processes.append(process)
            accounts.append(parent.recv())
            conns.append(parent)
        origin = clock() + 50*MS
        spy.origin = origin
        sid = [uuid.uuid4().hex for _ in range(2)]
        enrollment = [(uuid.uuid4().hex,group,sid[a],boot,"CLOCK_MONOTONIC",*accounts[a],origin) for a in range(2)]
        engines = {(a,m):stream.Issuance(sealed.model, sealed.policy, enrollment[a]) for a in range(2) for m in MODES}
        def publisher(actor, mode):
            def emit(row):
                if row["tick_ns"] <= origin + HORIZON:
                    source.send(json.dumps([actor, mode, row["tick_ns"]-origin, clock()-origin,
                                            row["point"]["A"],row["point"]["B"], row["reason"],
                                            *row["measured_probability"].values()], separators=(",",":")).encode())
            return emit
        writers = {key:publisher(*key) for key in engines}
        for conn in conns:
            conn.send(origin)
        wait_until(origin)
        next_poll = 0
        last_poll = [None,None]
        serial = {key:0 for key in engines}
        seen, poll_schedule = [], []
        rejected = [0,0]
        accepted = [0,0]
        while clock() < origin + HORIZON:
            now = clock()
            due = (now-origin)//(4*MS)
            if due >= next_poll:
                spy.poll(due)
                poll_schedule.append(due)
                next_poll = due + 1
            # Do not let a label or a later receipt change an earlier decision.
            now = clock()
            for key,engine in engines.items():
                engine.advance(now, writers[key])
            deadline = min(origin + next_poll*4*MS, min(e.next_tick for e in engines.values()), origin+HORIZON)
            try:
                kind,a,seq,stamp,values = spy.pipe.get(timeout=max(0,(deadline-clock())/1e9))
            except queue.Empty:
                continue
            received = clock()
            gap = kind=="poll" and last_poll[a] is not None and seq != last_poll[a]+1
            if kind=="poll":
                last_poll[a] = seq
            if kind=="change":
                # The deliberately misrouted packet retains the other observer's actual binding.
                other = 1-a
                response = engines[other,"notify"].receive(enrollment[a], {}, received, writers[other,"notify"])
                if response != "rejected_foreign_binding":
                    raise ValueError("foreign identity accepted")
                rejected[other] += 1
                accepted[a] += 1
            for m in MODES if kind=="poll" else ("notify",):
                key = a,m
                if gap:
                    serial[key] += 1
                serial[key] += 1
                sample = dict(slot=serial[key], lower_ns=stamp, received_ns=stamp, ok=True, **dict(zip(FIELDS,values)))
                response = engines[key].receive(enrollment[a], sample, received, writers[key])
                if response not in ("accepted","reset_stale_receipt"):
                    raise ValueError(response)
            seen.append([kind,a,seq,stamp-origin,received-origin,*values])
        now = clock()
        for key,engine in engines.items():
            engine.close(now, writers[key])
        source.send(b"stop")
        events = result_conn.recv()
        observer.join(3)
        calls = [row for conn in conns for row in conn.recv()]
        for proc in processes:
            proc.join(3)
        if observer.exitcode != 0 or any(p.exitcode != 0 for p in processes):
            raise RuntimeError("client or external receiver failed")
        spy.origin = None
        return dict(group=group, calls=calls, reads=seen, schedule=poll_schedule, sid=sid,
                    events=[[r[0]-origin,*r[1:]] for r in events], changes=spy.events, emitted=spy.emitted,
                    suppressed=spy.suppressed, delivered=accepted, foreign_rejected=rejected)


def main(output):
    if os.getuid()==0 or not Path("/proc/sys/kernel/random/boot_id").is_file():
        raise RuntimeError("ordinary Linux user required")
    output.mkdir()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    q=HERE.parent/"workflow_queue_v2/measured"
    model=stream.runtime.load_model(q/"wq2-model.json",stream.MODEL_SHA,q/"wq2-policy.json",stream.POLICY_SHA)
    registration=json.loads((HERE/"registration.json").read_bytes())
    for name,pin in registration["files"].items():
        if hashlib.sha256((HERE/name).read_bytes()).hexdigest()!=pin:
            raise ValueError("registration differs")
    for group in range(GROUPS):
        with tempfile.TemporaryDirectory() as temp:
            data=group_capture(Path(temp),group,model,boot)
        data["boot_sha256"]=hashlib.sha256(boot.encode()).hexdigest()
        data["registration_sha256"]=hashlib.sha256((HERE/"registration.json").read_bytes()).hexdigest()
        with gzip.open(output/f"g{group:02d}.json.gz","xb") as f:
            f.write(json.dumps(data,separators=(",",":"),allow_nan=False).encode())
        print(group,flush=True)


if __name__=="__main__":
    main(Path(sys.argv[1]))
