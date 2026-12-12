"""Acquire one prospective Windows transfer of unchanged Linux-trained model weights."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import gzip
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import platform
import queue
import random
import sys
import tempfile
import threading
import time
import uuid

from workflow_queue_admission.method import Session as Rule
from workflow_queue_admission_fit.model import Session as Learned
from .design import BLACKOUT, CODES, END, LANES, MS, PERIOD, SEED, TICKS, schedule


HERE = Path(__file__).resolve().parent
LAB = HERE.parent
clock = time.monotonic_ns


def wait_until(target):
    remaining = (target - clock()) / 1e9
    if remaining > 0:
        time.sleep(remaining)


def caller(lanes, admin, group):
    admin.send('ready')
    origin = admin.recv()
    def run(lane, tasks):
        output = []
        pipe = lanes[lane]
        for offset, code, delays, tag in tasks:
            wait_until(origin + offset*MS)
            entered = clock() - origin
            pipe.send((code, delays))
            confirmed = clock() - origin
            pages = pipe.recv()
            returned = clock() - origin
            return_upper = clock() - origin
            if pages != len(delays):
                raise ValueError('incomplete read returned to caller')
            output.append([lane, code, pages, tag, entered, confirmed, returned, return_upper])
        pipe.send(None)
        pipe.close()
        return output
    with ThreadPoolExecutor(max_workers=LANES) as pool:
        jobs = [pool.submit(run, lane, tasks) for lane, tasks in enumerate(schedule(group))]
        calls = [row for future in jobs for row in future.result(timeout=12)]
    admin.send(calls)
    admin.close()


def receiver(incoming, result):
    result.send('ready')
    rows = []
    while True:
        row = incoming.recv()
        arrival = clock()
        if row is None:
            break
        rows.append([arrival, *row])
    result.send(rows)
    result.close()


class Station:
    """Instrument the actual admitted page objects, including the executing page."""
    def __init__(self, base, sid, epoch):
        self.directory = base/'directory'
        self.directory.mkdir()
        for i in range(12):
            (self.directory/f'page{i}').write_bytes(bytes([i]))
        self.file = base/'file.bin'
        self.file.write_bytes(bytes(range(128))*128)
        self.sid, self.epoch = sid, epoch
        self.origin = None
        self.lock = threading.Lock()
        self.live = {}
        self.proofs = {}
        self.revision = 0
        self.history = []
        self.transport = queue.Queue()

    def snapshot_locked(self, change):
        stamp = clock() - self.origin
        if change:
            self.revision += 1
        rows = []
        for token,(code,pages) in self.live.items():
            if token not in self.proofs:
                self.proofs[token] = [self.sid, self.epoch, code, token, len(pages), stamp, self.revision]
            rows.append([code, token, len(pages), self.proofs[token]])
        if change:
            self.history.append([stamp, self.revision, [row[:3] for row in rows]])
        if not BLACKOUT[0] < stamp <= BLACKOUT[1]:
            self.transport.put((stamp, self.revision, rows))

    def serve(self, pipe):
        with contextlib.closing(pipe):
            while True:
                payload = pipe.recv()
                if payload is None:
                    return
                code, offsets = payload
                token = uuid.uuid4().hex[:16]
                start = clock()
                pages = list(enumerate(offsets))
                completed = 0
                with self.lock:
                    self.live[token] = (code, pages.copy())
                    self.snapshot_locked(True)
                for index, delay in pages:
                    wait_until(start + delay*MS)
                    if code == 'A':
                        with os.scandir(self.directory) as entries:
                            if len(list(entries)) != 12:
                                raise ValueError('directory read failed')
                    else:
                        with self.file.open('rb') as f:
                            f.seek(index*128)
                            if len(f.read(128)) != 128:
                                raise ValueError('file read failed')
                    completed += 1
                    with self.lock:
                        self.live[token][1].pop(0)
                        if not self.live[token][1]:
                            del self.live[token]
                            del self.proofs[token]
                        self.snapshot_locked(True)
                pipe.send(completed)


def group_capture(i, base, frozen):
    ctx = multiprocessing.get_context('spawn')
    sid, epoch = uuid.uuid4().hex, uuid.uuid4().hex
    models = {'fit':Learned(sid, epoch, frozen), 'rule':Rule(sid, epoch)}
    station = Station(base, sid, epoch)
    source_reads = []
    with contextlib.ExitStack() as clean:
        pairs = [ctx.Pipe() for _ in range(LANES)]
        admin, child = ctx.Pipe()
        incoming, outgoing = ctx.Pipe(duplex=False)
        obs, res = ctx.Pipe()
        observer = ctx.Process(target=receiver, args=(incoming,res))
        client = ctx.Process(target=caller, args=([b for a,b in pairs], child, i))
        for process in (observer,client):
            process.start()
            clean.callback(process.terminate)
        for pipe in [child,incoming,res,*[b for a,b in pairs]]:
            pipe.close()
        for pipe in (admin,outgoing,obs):
            clean.callback(pipe.close)
        if not obs.poll(12) or obs.recv()!='ready' or not admin.poll(12) or admin.recv()!='ready':
            raise RuntimeError('child process did not arm')
        with ThreadPoolExecutor(max_workers=LANES) as pool:
            servers = [pool.submit(station.serve, a) for a,b in pairs]
            origin = clock() + 40*MS
            station.origin = origin
            tick = PERIOD
            issuance = ('fit','rule') if i%2 else ('rule','fit')
            def advance(now):
                nonlocal tick
                while tick<=END and tick<=now:
                    for mode in issuance:
                        row = models[mode].decide(tick)
                        outgoing.send([mode,tick,clock()-origin,row])
                    tick += PERIOD
            admin.send(origin)
            wait_until(origin)
            next_poll = 0
            while tick<=END:
                now = clock()-origin
                advance(now)
                if now >= next_poll:
                    with station.lock:
                        station.snapshot_locked(False)
                    next_poll = (now//(4*MS)+1)*4*MS
                stop = min(next_poll, tick)
                try:
                    src,rev,items = station.transport.get(timeout=max(0,(stop-(clock()-origin))/1e9))
                except queue.Empty:
                    continue
                received = clock()-origin
                advance(received)
                for estimator in models.values():
                    if estimator.receive(sid,epoch,rev,src,received,items)!='queued':
                        raise ValueError('invalid own source packet')
                source_reads.append([src, received, rev, items])
            outgoing.send(None)
            if not obs.poll(12) or not admin.poll(12):
                raise TimeoutError('missing caller or receiver log')
            external = [[arr-origin,*rest] for arr,*rest in obs.recv()]
            calls = admin.recv()
            for server in servers:
                server.result(timeout=12)
        for process in (observer,client):
            process.join(12)
            if process.exitcode!=0:
                raise RuntimeError('child process failed')
    return {'group':i,'sid':sid,'epoch':epoch,'calls':calls,'source_reads':source_reads,
            'physical_revisions':station.history,'external':external}


def main(folder):
    if platform.system()!='Windows':
        raise ValueError('registered transfer platform is Windows')
    record = (HERE/'registration.json').read_bytes()
    registration = json.loads(record)
    for path,pin in registration['files'].items():
        if hashlib.sha256((LAB/path).read_bytes()).hexdigest()!=pin:
            raise ValueError('registered file changed: '+path)
    frozen = json.loads((LAB/'workflow_queue_admission_fit/frozen.json').read_bytes())
    folder.mkdir()
    order = list(range(96))
    random.Random(SEED+1).shuffle(order)
    for i in order:
        begin = time.time_ns()
        with tempfile.TemporaryDirectory() as work:
            data = group_capture(i,Path(work),frozen)
        data.update(registered_sha256=hashlib.sha256(record).hexdigest(),
                    utc_bracket_ns=[begin,time.time_ns()], os=platform.platform(), python=sys.version.split()[0])
        with gzip.open(folder/f'g{i:02d}.json.gz','xb',compresslevel=5) as f:
            f.write(json.dumps(data,separators=(',',':'),allow_nan=False).encode())
        print(i, flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    main(parser.parse_args().folder)
