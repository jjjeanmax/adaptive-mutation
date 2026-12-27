"""Local arithmetic payloads. Control/fallback ablation on the same recorded inputs."""
from base64 import b64encode
import json
import multiprocessing as mp
from pathlib import Path
import sys
import zlib

import capture242 as old
import live237 as prev
from live237 import HERE, check, recv, now, GroupDelivery, HEAD, ROW, UNKNOWN
from live237b import StartChannel, NumericLaunch
from phase_request_paired import PairedHistory

OUT = HERE/'records243f.zb64'
MODES = old.MODES
SIZES = (4096,65536)
ARMS = ('pipe/plain','signal/plain','pipe/split','signal/split','full','single')
LOCK = '5dbc7801174509ef3d300e38899445c42e67c58eb9c892668f2f68aa4b24a09f'


class RegisterOnly(PairedHistory):
    """Exclusive to a frame-based session, which overwrites all fallback pairs."""
    def estimate(self, kept, at, calls, receipts, lanes, notice, change):
        work = self._register(at, calls, receipts, notice)
        check(len(work)==len(calls))
        return (UNKNOWN,)*len(calls)


def pins():
    paths = (Path(__file__),HERE/'PLAN243F.md',HERE/'live237.py',HERE/'live237b.py',
             HERE/'live235.py',HERE/'capture242.py',HERE/'resume242.py',old.DEST,
             old.a.LAB/'phase_request_compact_tree.py',old.a.LAB/'phase_request_paired.py',
             old.a.LAB/'phase_request_numeric_launch.py',old.a.LAB/'phase_request_delivery_group.py')
    return dict(base=old.pins(),extra={p.name:old.a.c.digest(p) for p in paths})


def inputs(rec, run, mode):
    owners = old.h.base.b.schedule(rec['clients'])
    rows = list(old.h.streams(rec,run,mode))
    batches = []
    for pos in range(0,len(rows),2):
        issue = rows[pos]['loss']
        close, = rows[pos+1]['loss']
        check(close['op']=='close' and issue[-1]['op']=='issue')
        group = [owners[q['token']] for q in issue[-1]['calls']]
        batches.append((issue[2:] if pos==0 else issue,group,close))
    return rows[0]['loss'][:2],batches


def open_session(seats, model, optimized):
    state = old.Session(seats[0]['session'],0,model,variant='control')
    if optimized:
        state.tracker = RegisterOnly(model)
    for seat in seats:
        check(not state.feed(seat))
    frames = [state.open_frame(slot=f'w{k}',generation=1,operand=object(),at=2)
              for k in (0,1)]
    return state,frames


def issue(state, frames, events, group):
    for message in events[:-1]:
        check(not state.feed(message))
    current = events[-1]
    for q,idx in zip(current['calls'],group,strict=True):
        f = frames[idx]
        state.observe(token=q['token'],frame=f,operand=f.operand,at=current['at']-1)
    return state.feed(current)


def verify_conditions(root, model):
    check(old.a.c.digest(old.DEST)==LOCK)
    saved = json.loads(old.DEST.read_bytes())
    check(old.pins()==saved['pins'])
    total = 0
    for i,rec in enumerate(old.h.f.m.source(root)):
        owners = old.h.base.b.schedule(rec['clients'])
        for mode in MODES:
            blocks = list(old.h.streams(rec,i,mode))
            for arm in old.ARMS:
                stream = 'loss' if arm in old.ARMS[:3] else 'all_wrong'
                variant = arm if arm in old.ARMS[:3] else 'union'
                state = old.Session(f's{i}',0,model,variant=variant)
                state.tracker = RegisterOnly(model)
                registry = {}
                replies = []
                for pos,block in enumerate(blocks):
                    ev = block[stream]
                    if pos==0:
                        for e in ev[:2]:
                            check(not state.feed(e))
                        for k in (0,1):
                            registry[k]=state.open_frame(slot=f'w{k}',generation=1,
                                                         operand=object(),at=2)
                        ev = ev[2:]
                    out = old.project(ev,owners,state,registry,arm=='common')
                    if out is not None:
                        replies.append(out)
                result = tuple(map(b''.join,zip(*replies,strict=True)))
                check(result==tuple(map(old.unpack,saved['records'][f'{mode}/{arm}/{i}'])))
                total += len(result[1])
    check(total==60880)
    return total


def sequence(i, mode, repeat):
    d = (i+MODES.index(mode)) % len(ARMS)
    order = ARMS[d:]+ARMS[:d]
    return order[::-1] if repeat else order


def run(pipe, slot, serial, data, model, arm, size, repeat):
    seats,batches = data
    enabled = arm in ('full','single')
    if enabled:
        state,frames = open_session(seats,model,arm=='single')
    pipe.signal = not arm.startswith('pipe')
    pipe.send((size,repeat,'group' if enabled else arm.split('/')[1],len(batches)))
    check(recv(pipe)=='configured')
    log, finish = [],[]
    for events,group,close in batches:
        serial += 1
        n = len(group)
        start = now()
        pipe.send((serial,start,n))
        sent = now()
        if enabled:
            result = issue(state,frames,events,group)
            bound = now()
            pairs = tuple((r['main'],r['fixed']) for r in result)
            proof = [int(x['task'][-1]) for x in result]
            check(proof == group)
        else:
            bound = sent
            pairs = (UNKNOWN,)*n
            proof = (-1,)*n
        chosen = now()
        published = slot.publish(serial,start,pairs) if enabled else None
        released = now()
        k,arrived,values = recv(pipe)
        barrier = now()
        check(k==serial and len(values)==n)
        if enabled:
            check(not state.feed(close))
        finish.append((barrier-start,now()-start))
        header = (serial,sent-start,sent-start,sent-start,bound-start,chosen-start,
                  -1 if published is None else published-start,released-start,arrived)
        rows = [(actual,observed,*pair,*row)
                for actual,observed,pair,row in zip(group,proof,pairs,values,strict=True)]
        log.append((header,rows))
    return serial, ((log,recv(pipe)),finish)


def capture(root):
    sys.path.insert(0,str(HERE.parents[1]/'.venv'/'local230'))
    from phase_request_compact_tree import CompactModel,NATIVE
    check(NATIVE)
    stamp = pins()
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    verified = verify_conditions(root,model)
    print('equivalent',verified,flush=True)
    records = {}
    serial = 0
    ctx = mp.get_context('spawn')
    slot = GroupDelivery(ctx)
    left,child = ctx.Pipe()
    link = NumericLaunch(ctx)
    pipe = StartChannel(left,link)
    worker = ctx.Process(target=prev.consumer,args=(StartChannel(child,link),slot))
    worker.start()
    child.close()
    try:
        check(recv(pipe)=='ready')
        for i,rec in enumerate(old.h.f.m.source(root)):
            for mode in MODES:
                data = inputs(rec,i,mode)
                for repeat in range(2):
                    for size in (SIZES[::-1] if repeat else SIZES):
                        for arm in sequence(i,mode,repeat):
                            serial,log = run(pipe,slot,serial,data,model,arm,size,repeat)
                            records[f'{i}/{mode}/{repeat}/{size}/{arm}'] = log
            print(i,serial,flush=True)
        pipe.send(None)
    finally:
        pipe.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join(5)
    check(worker.exitcode==0 and serial==245760 and stamp==pins() and len(records)==576)
    return dict(pins=stamp, verified=verified, head=HEAD,row=ROW,records=records,
                python=list(sys.version_info[:3]), compression=zlib.ZLIB_RUNTIME_VERSION,
                original_delivery=None, corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(len(raw),target.stat().st_size,old.a.c.digest(target))
