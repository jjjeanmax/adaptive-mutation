"""Compare a semaphore start to an ordinary pipe on the exact same workload."""
from base64 import b64encode
import json
import multiprocessing as mp
from pathlib import Path
import sys
import zlib

import live237 as prev_run
from live237 import a, b, s, f, u, prev, HERE, MODES, SIZES, check, recv, GroupDelivery, HEAD, ROW
from phase_request_numeric_launch import NumericLaunch

ARMS = ('pipe/plain','signal/plain','pipe/split','signal/split','pipe/group','signal/group')
DEST = HERE/'records237b.zb64'


def pins():
    paths = (Path(__file__),HERE/'PLAN237B.md',a.LAB/'phase_request_numeric_launch.py')
    return dict(control=prev_run.pins(),extra={p.name:a.c.digest(p) for p in paths})


class StartChannel:
    """Only substitute start headers, preserving independent control clocks."""
    def __init__(self, pipe, link):
        self.pipe,self.link = pipe,link
        self.todo = 0
        self.seq = 0
        self.outstanding = False
        self.signal = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.pipe.close()

    def poll(self, seconds):
        return self.pipe.poll(seconds)

    def send(self, value):
        if type(value) is tuple and len(value)==4:
            size,repeat,arm,n = value
            self.pipe.send((size,repeat,arm,n,self.signal))
        elif type(value) is tuple and len(value)==3 and type(value[2]) is int:
            check(not self.outstanding)
            if self.signal:
                self.link.send(*value)
                self.outstanding = True
            else:
                self.pipe.send(value)
        else:
            self.pipe.send(value)

    def recv(self):
        if self.todo:
            self.todo -= 1
            self.seq += 1
            return self.link.receive(self.seq) if self.signal else self.pipe.recv()
        value = self.pipe.recv()
        if type(value) is tuple and len(value)==5:
            self.todo,self.signal = value[3:]
            return value[:4]
        if self.outstanding:
            self.link.acknowledge(value[0])
            self.outstanding = False
        return value


def run(pipe, slot, serial, groups, alert, model, order, arm, size, repeat, inputs):
    channel, base = arm.split('/')
    pipe.signal = channel=='signal'
    return prev_run.run(pipe,slot,serial,groups,alert,model,order,base,size,repeat,inputs)


def capture(root):
    sys.path.insert(0, str(HERE.parents[1]/'.venv'/'local230'))
    from phase_request_compact_tree import CompactModel, NATIVE
    check(NATIVE)
    stamp = pins()
    past = prev.load()
    expected, sealed = s.load(), u.load()
    frozen = json.loads(f.MODEL.read_bytes())
    records = {}
    serial = 0
    ctx = mp.get_context('spawn')
    slot = GroupDelivery(ctx)
    left, child = ctx.Pipe()
    link = NumericLaunch(ctx)
    pipe = StartChannel(left,link)
    worker = ctx.Process(target=prev_run.consumer, args=(StartChannel(child,link), slot))
    worker.start()
    child.close()
    try:
        check(recv(pipe) == 'ready')
        for i, rec in enumerate(f.m.source(root)):
            inputs = prev_run.h.adapter(rec)
            for mode in MODES:
                prefix = f'{i}/{mode}'
                _, joint = prev_run.h.targets(prefix, expected, sealed)
                old = prev.cap.decode(past.pop(prefix))
                groups = b.workload(rec, i, mode, {j for j,x in enumerate(old) if x[2]})
                alert = s.h.alerts(rec, 0)
                offset = (i+MODES.index(mode)) % len(ARMS)
                sequence = ARMS[offset:]+ARMS[:offset]
                for repeat in range(2):
                    first = (i+repeat)%2
                    for size in (SIZES[::-1] if repeat else SIZES):
                        for arm in (sequence[::-1] if repeat else sequence):
                            model = None
                            if arm.endswith('/group'):
                                model = CompactModel(frozen)
                            serial, log = run(pipe, slot, serial, groups, alert, model,
                                              (first, 1-first), arm, size, repeat, inputs)
                            records[f'{prefix}/{repeat}/{size}/{arm}'] = log
                            if arm.endswith('/group'):
                                target = joint
                                check([row[2:4] for _, rows in log[0][0] for row in rows] == target)
            print(i, serial, flush=True)
        pipe.send(None)
    finally:
        pipe.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join(5)
    check(worker.exitcode == 0 and not past and stamp == pins())
    check(len(records) == 576 and serial == 245760)
    return dict(pins=stamp, head=HEAD, row=ROW, records=records,
                python=list(sys.version_info[:3]), compression=zlib.ZLIB_RUNTIME_VERSION,
                original_delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])), sort_keys=True, separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw, 9))+b'\n')
    print(len(raw), target.stat().st_size, a.c.digest(target))
