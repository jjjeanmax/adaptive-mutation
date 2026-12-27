"""Local arithmetic only. An independent process owns the attempt lifecycle."""
from base64 import b64encode
from itertools import permutations
import multiprocessing as mp
import random
import sys
import zlib

import guard240
from live240 import HERE, Path, LAB, DUE, receive, owner, linked, require, now
from live240 import digest, pack, observe239, start, predict
import live240

PLAN = 'cfd62caaca1dd25e9f94d214d1a73942d31e9fc67c5e7c1cee1e230d798b1f4d'
DEST = HERE/'records241b.zb64'
MODES = ('cache','query','locked')
ORDERS = tuple(permutations(MODES))
STATES = ('active','end_before','retry_before','end_between','retry_between')
REPEATS = 12
SIZES = (2_000_000,5_000_000)
SEED = 2410027


def pins():
    paths = (Path(__file__),HERE/'PLAN241B.md',HERE/'guard240.py')
    freeze = {p.name:digest(p) for p in paths}
    require(freeze['PLAN241B.md']==PLAN)
    return dict(base=live240.pins(),extra=freeze)


def plan(repeats):
    rng = random.Random(SEED)
    for lower in SIZES:
        for i in range(repeats):
            yield lower,lower+rng.randrange(801)*1000,ORDERS[i%len(ORDERS)]


def conditions(n):
    rng = random.Random(SEED+1)
    for _ in range(n):
        yield from rng.sample(STATES,len(STATES))


def clock(origin):
    return now()-origin


def authority(pipe,origin,lock,slot,n):
    """Only this process changes slot. All closes including retries use the same lock."""
    def tick():
        return clock(origin)
    pipe.send('ready')
    for scenario in conditions(n):
        log = dict(case=scenario)
        for j in (0,1):
            require(receive(pipe)==('register',j))
            with lock:
                if not j:
                    require(tuple(slot)==(-1,-1))
                    slot[0] = 0
                    log['begin'] = tick()
                require(tuple(slot)==(0,-1))
                slot[1] = j
                opened = log[f'open{j}'] = tick()
            pipe.send(opened)
            for phase in ('before','between'):
                require(receive(pipe)==phase)
                with lock:
                    log[f'{phase}{j}'] = tick()
                    if j and scenario.endswith('_'+phase):
                        require(tuple(slot)==(0,1))
                        slot[0] = -1
                        log['end'] = tick()
                        if scenario.startswith('retry'):
                            slot[0] = 1
                            log['retry'] = tick()
                # Identical barrier acknowledgement, no life state revealed.
                pipe.send('ok')
            require(receive(pipe)=='release')
            with lock:
                if j:
                    if slot[0]==0:
                        log['end'] = tick()
                    if slot[0]==1:
                        log['retry_end'] = tick()
                    slot[0] = -1
                slot[1] = -1
                log[f'released{j}'] = tick()
            pipe.send(log if j else 'ok')
    pipe.close()


def probe(slot, lock, tick):
    with lock:
        started = tick()
        identity = tuple(slot)
        finished = tick()
    return dict(start=started,stop=finished,owner=identity[0],operation=identity[1])


def choose(mode,cells,k,slot,lock,query,j,mask,usable,until,tick):
    """Mutate a separate numeric cell, only the third mode reads current ownership."""
    def apply():
        entered = tick()
        if mode=='locked':
            current = tuple(slot)
        elif mode=='query':
            current = query['owner'],query['operation']
        else:
            current = 0,j
        authorized = usable and current==(0,j)
        decision = tick()
        change = authorized and decision<until
        if change:
            cells[k] += mask
        complete = tick()
        return dict(entered=entered,owner=current[0],operation=current[1],decision=decision,
                    complete=complete,change=change,cell=cells[k])
    begin = tick()
    if mode=='locked':
        with lock:
            result = apply()
    else:
        result = apply()
    result.update(begin=begin,done=tick())
    return result


def numeric_until(values, tick, stop):
    """Real array work to create equal nominal budgets. Never replace measured time."""
    subtotal,k = 0,0
    while tick()<stop:
        subtotal += sum(values)
        k += 1
    return k,subtotal


def session(pipe,origin,lock,slot,model,delay,order,values):
    def tick():
        return clock(origin)
    observer = guard240.Session('s',0,model,original=True)
    records = []
    for j in (0,1):
        t = dict(issued=tick())
        t['bind'] = tick()
        start(observer.feed,j,t)
        pipe.send(('register',j))
        t['accepted'] = receive(pipe)
        t.update(seen=tick(),fields=tick(),marker=0)
        answer = predict(observer.feed,j,t,tick)
        t['emitted'] = tick()
        copy = answer.copy()
        usable = linked(copy,j) and copy['main'].bit_count()==1
        t.update(read=tick(),mask=copy['main'],fixed=copy['fixed'],bound=linked(copy,j))
        cells = [0]*len(MODES)
        pipe.send('before')
        require(receive(pipe)=='ok')
        t['work1'] = numeric_until(values,tick,t['issued']+2*delay//5)
        t['probe'] = probe(slot,lock,tick)
        pipe.send('between')
        require(receive(pipe)=='ok')
        t['work2'] = numeric_until(values,tick,t['issued']+delay)
        t['actions'] = {mode:choose(mode,cells,MODES.index(mode),slot,lock,t['probe'],j,
                                    t['mask'],usable,t['issued']+DUE,tick) for mode in order}
        pipe.send('release')
        ledger = receive(pipe)
        require(j or ledger=='ok')
        # The observer registers a service result, never the lost attempt end.
        t['close'] = tick()
        close(observer,j,t['close'])
        records.append(t)
    return dict(ledger=ledger,records=records)


def close(observer,j,when):
    item = dict(token=live240.token(j),before='k',after='k',status=200,witness=None,
                joined=False,**owner(0))
    observer.feed(dict(session='s',op='close',at=when,results=[item]))
    require(not observer.ended and not observer.failed and not observer.gap)


def capture(repeats):
    stamp = pins()
    model = observe239.model()
    values = tuple(range(256))
    origin = now()
    context = mp.get_context('spawn')
    pipe, child = context.Pipe()
    lock = context.Lock()
    slot = context.RawArray('i',[-1,-1])
    n = repeats*len(SIZES)
    proc = context.Process(target=authority,args=(child,origin,lock,slot,n))
    proc.start()
    child.close()
    blocks = []
    try:
        require(receive(pipe)=='ready')
        for lower,delay,order in plan(repeats):
            rows = [session(pipe,origin,lock,slot,model,delay,order,values) for _ in STATES]
            blocks.append(dict(lower=lower,delay=delay,order=order,sessions=rows))
    finally:
        pipe.close()
        proc.join(5)
        if proc.is_alive():
            proc.terminate()
            proc.join(5)
    require(proc.exitcode==0 and stamp==pins())
    return dict(pins=stamp,blocks=blocks,python=list(sys.version_info[:3]))


if __name__ == '__main__':
    require(sys.argv[1:] in (['--probe'],['--write']))
    if sys.argv[1]=='--probe':
        data = capture(1)
        print('probe',len(data['blocks']),'blocks, no file')
    else:
        require(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture(REPEATS)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('sha256',digest(DEST))
