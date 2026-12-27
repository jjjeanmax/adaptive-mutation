"""Compare two nonblocking read schedules for a passive local consumer."""
from base64 import b64encode
import json
import multiprocessing as mp
from pathlib import Path
import sys
import zlib

import live237 as prev_run
from live237 import a, b, s, f, u, prev, HERE, MODES, SIZES, check, recv, GroupDelivery, HEAD, ROW
from live237 import now, t, UNKNOWN, LIMIT, together, Counter, CONTROLS
import live238 as parent
from live237b import StartChannel as Header
from phase_request_numeric_launch import NumericLaunch

ARMS = ('pipe/plain','signal/plain','pipe/split','signal/split','signal/direct','signal/early')
DEST = HERE/'records238b.zb64'



def pins():
    paths = (Path(__file__),HERE/'PLAN238B.md')
    return dict(control=parent.pins(),extra={p.name:a.c.digest(p) for p in paths})


class StartChannel(Header):
    early = False

    def send(self, value):
        if type(value) is tuple and len(value)==4 and value[2]=='group' and self.early:
            value = value[:2]+('early',value[3])
        super().send(value)


def run(pipe, slot, serial, groups, alert, model, order, arm, size, repeat, inputs):
    pipe.early = arm=='signal/early'
    return parent.run(pipe,slot,serial,groups,alert,model,order,
                      'signal/direct' if pipe.early else arm,size,repeat,inputs)


def early(raw, ticket, order, start, totals):
    """Stop polling after success. No reread of the group for later positions.

    For a position already delivered, both probes are absent, hit=3 and
    selected is the original completed copy, *before* this position's begin.
    """
    values = [None]*len(order)
    found = None
    selected = 0
    for j in order:
        begin = now()
        hit = 3 if found is not None else 0
        early = late = 0
        if found is None:
            found = ticket.probe_group(j)
            early = now()
            if found is not None:
                hit, selected = 1, early
        codec = zlib.compressobj()
        first = len(raw)//4
        head = codec.compress(raw[:first])
        point = now()
        if found is None:
            found = ticket.probe_group(j)
            late = now()
            if found is not None:
                hit, selected = 2, late
        if len(raw)==65536:
            mid = len(raw)//2
            head += codec.compress(raw[first:mid])
            first = mid
        chunk = head + codec.compress(raw[first:]) + codec.flush()
        ready = now()
        pair = UNKNOWN if found is None else found[j]
        use = now()
        if use-start>=LIMIT:
            pair = UNKNOWN
        totals[j,pair] += len(chunk)
        end = now()
        row = (begin,point,early,ready,late,selected if hit else 0,use,end)
        values[j] = ((*(v-start if v else -1 for v in row),hit,*pair,len(chunk)),chunk)
    return values


def consumer(pipe, slot):
    with pipe:
        serial = 0
        pipe.send('ready')
        while True:
            config = pipe.recv()
            if config is None:
                return
            size, repeat, arm, n = config
            raw = b.z.BODY[:size]
            ref = zlib.compress(raw)
            totals = Counter()
            pipe.send('configured')
            for _ in range(n):
                group, start, count = pipe.recv()
                arrived = now()
                serial += 1
                check(group==serial and arrived>=start)
                order = range(count-1,-1,-1) if repeat else range(count)
                if arm in ('early','group'):
                    ticket = slot.open_group(serial,start,count)
                    read = early if arm=='early' else together
                    values = read(raw,ticket,order,start,totals)
                else:
                    ticket = slot.open(serial,start,count) if arm not in CONTROLS else None
                    values = [None]*count
                    for j in order:
                        values[j] = t.compress_one(raw,ticket,j,arm!='plain',start,totals)
                check(all(block==ref for _,block in values))
                pipe.send((serial,arrived-start,[row for row,_ in values]))
            pipe.send(sorted([j,*pair,value] for (j,pair),value in totals.items()))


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
    worker = ctx.Process(target=consumer, args=(StartChannel(child,link), slot))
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
                            if arm.endswith(('/direct','/early')):
                                model = CompactModel(frozen)
                            serial, log = run(pipe, slot, serial, groups, alert, model,
                                              (first, 1-first), arm, size, repeat, inputs)
                            records[f'{prefix}/{repeat}/{size}/{arm}'] = log
                            if arm.endswith(('/direct','/early')):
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
