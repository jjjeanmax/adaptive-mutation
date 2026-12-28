"""One first read per ordinary 247C assignment, no sleeps or network services."""
from collections import Counter
import json
import multiprocessing as mp
from pathlib import Path
import sys
import time
from time import perf_counter_ns as now

import ordinary247c as book
from capture261e import (RegistrationHistory, Call, Seen, Result, CATALOG, OPEN,
                         CompletionModel, HERE, fit, p, a)

DEST = HERE/'timing262b.json'
LIMIT = 250_000_000
COUNT = 150


def check(ok):
    if not ok:
        raise ValueError('262B: invalid source, order or observation')


def clock():
    c = time.get_clock_info('perf_counter')
    check(c.monotonic and not c.adjustable and c.implementation=='QueryPerformanceCounter()')
    return [c.implementation, c.resolution]


def pins():
    # Normalise repository checkouts, not the measured records.
    paths = [HERE/'PLAN262B.md', Path(__file__), Path(book.__file__), book.DEST,
             HERE/'capture261e.py', p.f.MODEL, Path(fit.__file__), fit.DEST]
    paths.extend(Path(m.__file__) for name,m in list(sys.modules.items())
                 if name.startswith('phase_request_') and Path(m.__file__).parent==a.LAB)
    return {f.name:book.digest(f.read_bytes().replace(b'\r\n',b'\n')) for f in paths}


def worker(pipe):
    """The numerical result does not depend on the presence of a forecast."""
    with pipe:
        pipe.send(clock())
        for serial, (family,waits,length,cycles) in enumerate(book.design(),1):
            order = book.permitted(serial,family,length,cycles)[0]
            job = book.Message(order,0)
            check(pipe.recv()==serial)
            period = 0
            while True:
                opening = now()
                pipe.send((serial,'open',opening))
                ledger = book.issue_book(order) if period>=waits else None
                code = 409 if ledger is None else 200
                pipe.send((serial,code,now()))
                if ledger is not None:
                    break
                period += 1
            start = now()
            pipe.send((serial,'read',start))
            running = now()
            section = job.request.sections[job.position]
            values = ledger[section]
            row = (order.cycle,job.position,section,len(values),sum(values))
            end = now()
            pipe.send((serial,running,end,row,values))


def consumer(pipe):
    """No clock or outcome from the book reaches this process before counting."""
    with pipe:
        pipe.send(clock())
        totals = [0]*64
        for serial in range(1,COUNT+1):
            msg = pipe.recv()
            received = now()
            token,mask,issued = msg
            check(token==serial and type(mask) is int and 1<=mask<=63 and issued<=received)
            valid = now()
            totals[mask] += 1
            applied = now()
            pipe.send((token,mask,received,valid,applied))
        pipe.send(totals)


def model_and_rules():
    return CompletionModel(json.loads(p.f.MODEL.read_bytes())), fit.table()


class Intake:
    """Only responses to preceding calls are visible to the model."""
    def __init__(self,model,rules):
        self.obs = RegistrationHistory(model,rules)
        self.key = 'waiting'
        self.receipts = ()
        self.proof = None
        self.step = 0

    def begin(self,kind,at):
        read = kind=='read'
        check(read or kind=='open')
        self.token = 'ledger' if read else 'batch'+str(self.step)
        call = Call(self.token,self.key,'GET' if read else 'POST',0,CATALOG if read else OPEN)
        opt = self.obs.options(at,call,self.receipts,proof=self.proof)
        check(not self.obs.broken)
        return opt.scoped

    def close(self,code,stamp):
        check(code in (200,409))
        if code==200:
            self.key = 'registered'
        self.proof = self.obs.close(Result(self.token,self.key,code,False),
                                    True if code==200 else None,access_source=False)
        check(not self.obs.broken)
        self.receipts = (Seen(self.token,self.key,stamp),)
        self.step += 1


def observe(worker_pipe,consumer_pipe,serial,model,rules):
    adapter = Intake(model,rules)
    opening = []
    worker_pipe.send(serial)
    while True:
        task,kind,start = worker_pipe.recv()
        at = now()
        check(task==serial)
        answer = adapter.begin(kind,at)
        if kind=='read':
            issued = now()
            consumer_pipe.send((serial,answer,issued))
            break
        ref,code,done = worker_pipe.recv()
        seen = now()
        check(ref==serial)
        adapter.close(code,seen)
        opening.append([start,at,done,seen,code])
    ref,running,end,row,values = worker_pipe.recv()
    finished = now()
    check(ref==serial)
    adapter.close(200,finished)
    bound,mask,received,valid,applied = consumer_pipe.recv()
    check((bound,mask)==(serial,answer))
    return dict(order=serial,opening=opening,start=start,running=running,end=end,
                observed=at,issued=issued,received=received,valid=valid,applied=applied,
                finished=finished,mask=mask,row=list(row),values=list(values))


def capture():
    info = clock()
    model,rules = model_and_rules()
    stamp = pins()
    ctx = mp.get_context('spawn')
    work,child = ctx.Pipe()
    audit,other = ctx.Pipe()
    processes = []
    try:
        for target,pipe in ((worker,child),(consumer,other)):
            proc = ctx.Process(target=target,args=(pipe,))
            proc.start()
            processes.append(proc)
            pipe.close()
        check(work.recv()==info and audit.recv()==info)
        rows = [observe(work,audit,i,model,rules) for i in range(1,COUNT+1)]
        totals = audit.recv()
        for proc in processes:
            proc.join(5)
            check(proc.exitcode==0)
    finally:
        for channel in (work,child,audit,other):
            channel.close()
        for proc in processes:
            if proc.is_alive():
                proc.terminate()
                proc.join(5)
    check(pins()==stamp)
    return dict(clock=info,python=list(sys.version_info[:3]),pins=stamp,rows=rows,
                totals=totals,corporate=None)


def in_time(at,start,end):
    return start<=at<min(start+LIMIT,end)


def classify(row):
    result = Counter(n=1)
    mask = row['mask']
    check(type(mask) is int and 1<=mask<=63)
    result['correct' if mask==1 else 'ambiguous_kept' if mask&1 else 'excluded'] += 1
    origin = row['opening'][0][0]
    for event in ('observed','issued','received','valid','applied'):
        at = row[event]
        if in_time(at,row['start'],row['end']):
            result[event] += 1
            if mask==1:
                result['correct_'+event] += 1
        if mask==1 and in_time(at,origin,row['end']):
            result['task_correct_'+event] += 1
    return result


def verify(record):
    check(record['pins']==pins() and record['corporate'] is None)
    model,rules = model_and_rules()
    source = json.loads(book.DEST.read_bytes())['runs']
    totals = [0]*64
    parts = {k:Counter() for k in ('all',*map(str,range(5)))}
    previous = 0
    for i,(design,r,source_run) in enumerate(zip(book.design(),record['rows'],source,strict=True),1):
        family,waits,length,cycles = design
        check(r['order']==i and len(r['opening'])==waits+1)
        order = book.permitted(i,family,length,cycles)[0]
        adapter = Intake(model,rules)
        initial = [409]*waits+[200,200]
        check([ev[3] for ev in source_run['events'][:len(initial)]]==initial)
        prev_seen = prev_done = previous
        for j,(start,at,done,seen,code) in enumerate(r['opening']):
            check(prev_done<=start<=done<=seen and start<=at<=seen and prev_seen<at)
            check(code==initial[j])
            adapter.begin('open',at)
            adapter.close(code,seen)
            prev_seen,prev_done = seen,done
        check(prev_done<=r['start']<=r['running']<=r['end']<=r['finished'])
        check(prev_seen<r['observed'] and r['start']<=r['observed']<=r['issued']<=r['finished'])
        check(r['issued']<=r['received']<=r['valid']<=r['applied'])
        check(r['mask']==adapter.begin('read',r['observed']))
        adapter.close(200,r['finished'])
        previous = max(r['applied'],r['finished'])
        # Independent arithmetic and section check from the written order.
        expected = 20*(5*(10*i+1)+order.sections[0])
        check(r['values']==[expected+2*j for j in range(8)])
        check(r['row']==[1,0,order.sections[0],8,4*(2*expected+14)])
        totals[r['mask']] += 1
        for k in ('all',str(waits)):
            parts[k].update(classify(r))
    check(sum(totals)==COUNT and record['totals']==totals)
    return parts


def report(record):
    from statistics import median
    counts = verify(record)
    print(json.dumps(counts,sort_keys=True))
    for origin in ('start','task'):
        for event in ('running','end','observed','issued','received','valid','applied'):
            ns = sorted(r[event]-(r['opening'][0][0] if origin=='task' else r[origin])
                        for r in record['rows'])
            print(origin,event,'ns median/max',median(ns),ns[-1])
    print('compute ns median',median(r['end']-r['running'] for r in record['rows']))
    print('transfer ns median',median(r['received']-r['issued'] for r in record['rows']))
    print('sum',sum(r['row'][-1] for r in record['rows']))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    if sys.argv[1:]:
        check(not DEST.exists())
        payload = capture()
        verify(payload)
        with DEST.open('xb') as f:
            f.write(book.pack(payload))
    report(json.loads(DEST.read_bytes()))
