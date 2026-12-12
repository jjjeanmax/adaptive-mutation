"""Local QPC file workload. Only an attached observer can see a new admission."""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

from workflow_queue_transfer_review import collect as old
from workflow_queue_transfer_review.collect_qpc import attest, receiver_qpc, ORIGINAL_CALLER
from .design import BOUNDS, MS, assignment, order, schedule


HERE = Path(__file__).resolve().parent
LAB = HERE.parent


class Sensor:
    def __init__(self):
        self.previous = None
        self.receipts = {}

    def observe(self, sid, epoch, current, stamp, rev):
        tokens = {x[1] for x in current}
        self.receipts = {k:v for k,v in self.receipts.items() if k in tokens}
        for code, token, depth in current:
            if self.previous is not None and token not in self.previous:
                self.receipts[token] = [sid,epoch,code,token,depth,stamp,rev]
        self.previous = tokens
        return [[*row,self.receipts.get(row[1])] for row in current]


class Station(old.Station):
    def __init__(self, path, sid, epoch, profile, arm):
        super().__init__(path, sid, epoch)
        self.low, self.high = (t*MS for t in BOUNDS[profile])
        self.arm = arm
        self.sensor = Sensor()
        self.lifecycle = []

    def snapshot_locked(self, change):
        stamp = time.perf_counter_ns()-self.origin
        if change:
            self.revision += 1
        current = [[code,token,len(pages)] for token,(code,pages) in self.live.items()]
        # The inherited service releases these bookkeeping slots on completion.
        # Observer receipts live exclusively in Sensor.receipts.
        for _,token,_ in current:
            self.proofs[token] = None
        if change:
            self.history.append([stamp,self.revision,current])
        silent = self.low < stamp <= self.high
        if self.arm == 'sensor_restart':
            if silent:
                if self.sensor is not None:
                    self.lifecycle.append(['stopped',stamp])
                    self.sensor = None
                return
            if self.sensor is None:
                self.sensor = Sensor()
                self.lifecycle.append(['new_sensor',stamp])
        rows = self.sensor.observe(self.sid,self.epoch,current,stamp,self.revision)
        if not silent:
            self.transport.put((stamp,self.revision,rows))


def caller(lanes, admin, group):
    attest('caller')
    old.schedule = schedule
    old.clock = time.perf_counter_ns
    ORIGINAL_CALLER(lanes,admin,group)


def pins():
    registration = (HERE/'registration.json').read_bytes()
    parsed = json.loads(registration)
    for name,digest in parsed['sha256'].items():
        if hashlib.sha256((LAB/name).read_bytes()).hexdigest() != digest:
            raise ValueError(f'file differs from registration: {name}')
    return hashlib.sha256(registration).hexdigest()


def capture(folder, publication):
    reg_sha = pins()
    if len(publication)!=40 or any(c not in 'abcdef0123456789' for c in publication):
        raise ValueError('supply the externally published registration commit')
    folder.mkdir()
    frozen=json.loads((LAB/'workflow_queue_admission_fit/frozen.json').read_bytes())
    old.caller,old.receiver,old.clock=caller,receiver_qpc,time.perf_counter_ns
    for i in order():
        profile,block,arm=assignment(i)
        saved = []
        def make_station(path,sid,epoch):
            instance=Station(path,sid,epoch,profile,arm)
            saved.append(instance)
            return instance
        old.Station=make_station
        start=time.time_ns()
        try:
            with tempfile.TemporaryDirectory() as work:
                os.environ['LAB02_QPC_TRANSFER_DIRECTORY']=work
                attest('service')
                data=old.group_capture(i,Path(work),frozen)
                clocks=[json.loads((Path(work)/f'{role}.json').read_bytes()) for role in ('service','caller','receiver')]
                if len({(c['boot_domain_sha256'],c['implementation'],c['nominal_resolution_s']) for c in clocks})!=1:
                    raise ValueError('clock-domain mismatch')
            data.update(profile=profile,block=block,arm=arm,lifecycle=saved[0].lifecycle,clocks=clocks,
                        utc_bracket_ns=[start,time.time_ns()],registration_sha256=reg_sha,
                        publication_commit=publication)
            with gzip.open(folder/f'g{i:02d}.json.gz','xb',compresslevel=5) as f:
                f.write(json.dumps(data,separators=(',',':'),allow_nan=False).encode())
            print(i, flush=True)
        except Exception as exc:
            (folder/f'failed-g{i:02d}.json').write_text(json.dumps({'component':i,'error':str(exc),
                'utc':datetime.now(timezone.utc).isoformat()}),encoding='utf-8')
            raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--published-commit',required=True)
    args=parser.parse_args()
    capture(HERE/'measured',args.published_commit)
