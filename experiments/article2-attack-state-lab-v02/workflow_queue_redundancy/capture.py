"""Ordinary Linux service, authenticated-by-construction local endpoints and independent callers."""
import concurrent.futures
import contextlib
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "workflow_queue_v1"))
from scheduler import Station

NOW = time.monotonic_ns
MS = 1_000_000
FIELDS = ("a", "b", "a_depth", "b_depth")
PHASES = ("ordinary", "primary_cut", "both_cut", "reserve_wrong_sid", "restored")


def wait_until(target):
    remaining = target - NOW()
    if remaining > 0:
        time.sleep(remaining / 1e9)


def workload_plan(actor):
    for phase in range(len(PHASES)):
        base = phase * 1050
        first, second = ("A", "B") if actor == 0 else ("B", "A")
        for offset, code, delays in (
            (65, first, [14, 58, 110]), (325, second, [14, 105, 205]),
            (595, first, [65]), (605, first, [65]),
            (795, (first, second)[phase % 2], [14, 73, 140]),
        ):
            yield base + offset, code, delays


def caller(pipe, actor, address):
    start_ticks = int(Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19])
    pipe.send((os.getpid(), start_ticks))
    origin = pipe.recv()

    def invoke(offset, code, delays):
        wait_until(origin + offset * MS)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
            peer.settimeout(4)
            peer.connect(address)
            message = json.dumps([code, delays]).encode()
            begin_lo = NOW()
            def submit():
                begin_hi = NOW()
                peer.sendall(message)
                completed = int(peer.recv(40))
                return begin_hi, completed, NOW()
            begin_hi, completed, end_lo = submit()
            end_hi = NOW()
        if completed != len(delays):
            raise RuntimeError("actual page count differs from submitted work")
        return [actor, code, completed, offset, begin_lo-origin, begin_hi-origin, end_lo-origin, end_hi-origin]

    # Schedule a bounded pool without making later requests wait behind long-lived ones.
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        work = []
        for offset, code, delays in workload_plan(actor):
            wait_until(origin + offset * MS)
            work.append(pool.submit(invoke, offset, code, delays))
        pipe.send([f.result() for f in work])
    pipe.close()


class ClientEndpoint:
    """The address binds a real caller to its session. Work items carry no hidden label."""
    def __init__(self, path, station, actor):
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.listener.bind(str(path))
        self.listener.listen(8)
        self.address = str(path)
        self.station = station
        self.actor = actor
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        self.calls = []
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()

    def process(self, sock):
        with sock:
            code, delays = json.loads(sock.recv(512))
            now = NOW()
            pages = self.station.submit(self.actor, code, [now + d * MS for d in delays])
            sock.sendall(str(pages).encode())

    def serve(self):
        while True:
            peer, _ = self.listener.accept()
            if not peer.recv(1, socket.MSG_PEEK):
                peer.close()
                return
            self.calls.append(self.pool.submit(self.process, peer))

    def close(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as stop:
            stop.connect(self.address)
        self.thread.join(3)
        self.listener.close()
        self.pool.shutdown()
        if self.thread.is_alive():
            raise RuntimeError("client endpoint did not finish")
        for future in self.calls:
            future.result()


class Observer:
    def __init__(self, station, bound_actor):
        self.client, self.server = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.client.settimeout(.020)
        self.bound_actor = bound_actor
        self.station = station
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()
        self.cut_done = False

    def serve(self):
        while True:
            message = self.server.recv(96)
            if message == b"close":
                return
            counts = self.station.census(self.bound_actor)
            self.server.send(json.dumps([int(message), self.bound_actor, *[counts[k] for k in FIELDS]]).encode())

    def sample(self, slot, origin):
        begin = NOW()
        try:
            self.client.send(str(slot).encode())
            bound, values = None, []
            while True:
                token, actor, *fields = json.loads(self.client.recv(512))
                if token == slot:
                    bound, values = actor, fields
                    break
                if token > slot or NOW()-begin >= 20*MS:
                    raise TimeoutError("no response for the outstanding slot")
            return [begin-origin, NOW()-origin, 0, bound, *values]
        except OSError as exc:
            return [begin-origin, NOW()-origin, exc.errno or -1, None]

    def cut(self):
        if not self.cut_done:
            self.client.send(b"close")
            self.thread.join(1)
            if self.thread.is_alive():
                raise RuntimeError("telemetry peer failed to stop")
            self.server.close()
            self.cut_done = True

    def close(self):
        self.cut()
        self.client.close()


def collect(root):
    directory = root / "directory"
    directory.mkdir()
    for i in range(10):
        (directory / str(i)).write_text(str(i))
    blocks = root / "blocks"
    blocks.write_bytes(bytes(range(128))*16)
    stat = Station({"A": directory, "B": blocks})
    proc = multiprocessing.get_context("spawn")
    links, conns, workers = [], [], []
    with contextlib.ExitStack() as clean:
        clean.callback(stat.close)
        for actor in range(2):
            endpoint = ClientEndpoint(root / str(actor), stat, actor)
            clean.callback(endpoint.close)
            links.append([Observer(stat, actor), Observer(stat, actor)])
            for link in links[-1]:
                clean.callback(link.close)
            local, child = proc.Pipe()
            clean.callback(local.close)
            workers.append(proc.Process(target=caller, args=(child, actor, endpoint.address)))
            workers[-1].start()
            child.close()
            conns.append(local)
        identities = [conn.recv() for conn in conns]
        if identities[0] == identities[1]:
            raise ValueError("two distinct caller process generations required")
        origin = NOW() + 120*MS
        for conn in conns:
            conn.send(origin)
        rows, boundaries = [], []
        phase = -1
        slot = 0
        while slot*4 < 5250:
            wait_until(origin + slot*4*MS)
            elapsed = NOW()-origin
            if elapsed >= 5250*MS:
                break
            slot = max(slot, elapsed//(4*MS))
            current = elapsed//(1050*MS)
            if current != phase:
                if current != phase+1:
                    raise ValueError("entire phase unavailable")
                before = NOW()-origin
                for actor, channels in enumerate(links):
                    if current in (1, 2):
                        channels[current-1].cut()
                    if current in (3, 4):
                        for k in ([1] if current == 3 else [0, 1]):
                            channels[k].close()
                            channels[k] = Observer(stat, 1-actor if current == 3 else actor)
                            clean.callback(channels[k].close)
                boundaries.append([PHASES[current], before, NOW()-origin])
                phase = current
            for actor, (primary, reserve) in enumerate(links):
                rows.append([actor, slot, primary.sample(slot, origin), reserve.sample(slot, origin)])
            slot += 1
        calls = [row for c in conns for row in c.recv()]
        for worker in workers:
            worker.join(3)
            if worker.exitcode != 0:
                raise RuntimeError("ordinary client did not finish")
    return {"phase_brackets_ns":boundaries, "receipts":rows, "calls":calls,
            "boot_sha256":hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest(),
            "caller_generation_sha256":[hashlib.sha256(f"{pid}/{start}".encode()).hexdigest() for pid,start in identities],
            "clock":"CLOCK_MONOTONIC", "unprivileged":os.getuid()!=0}


if __name__ == "__main__":
    import gzip
    os.umask(0o077)
    if os.getuid()==0 or Path("/etc/hostname").read_text().strip()!="DMZ":
        raise ValueError("the registered operator is an ordinary DMZ user")
    with tempfile.TemporaryDirectory(prefix="wq-paths-") as tmp:
        data=collect(Path(tmp))
    with gzip.open(sys.argv[1],"xb") as f:
        f.write((json.dumps(data,separators=(",",":"))+"\n").encode())
