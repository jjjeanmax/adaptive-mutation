"""Registered live delivery experiment with ordinary local file reads and passive clients."""
import argparse
from collections import deque
from contextlib import ExitStack
from hashlib import sha256
import json
import multiprocessing
from multiprocessing.connection import wait
import os
from pathlib import Path
import random
import tempfile
import time
import uuid

from workflow_phase_guard.consumer_guard import CONSUMER_PROFILE, ConsumerGuard
from workflow_phase_guard.estimator import Guard, LOCAL_PROFILE

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE/'protocol.json').read_bytes())
CLOCK = time.perf_counter_ns
MS = 1_000_000
CONTENTS = (b'base\n', b'next\n', b'last\n')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def store(path, value):
    data = canonical(value)
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return sha256(data).hexdigest()


def await_time(stamp):
    remaining = stamp-CLOCK()
    if remaining>0:
        time.sleep(remaining/1e9)


def schedule():
    durations = PLAN['service_duration_ms']*(PLAN['sessions']//len(PLAN['service_duration_ms']))
    random.Random(PLAN['seed']).shuffle(durations)
    return durations


def ready(control):
    info = time.get_clock_info('perf_counter')
    control.send({'role_pid': os.getpid(),'implementation': info.implementation,
                  'resolution': info.resolution})
    return control.recv()


def caller(control, lane):
    binding,token = ready(control)
    entered = CLOCK()
    lane.send([binding,token])
    sent = CLOCK()
    task,values = lane.recv()
    returned = CLOCK()
    control.send(dict(token=task,entered=entered,after_send=sent,returned=returned,contents=values))


def service(control, lane, lifecycle, evidence, file):
    binding,token,span = ready(control)
    if lane.recv()!=[binding,token]:
        raise ValueError('client did not submit the enrolled service task')
    with open(file,'rb') as stream:
        begin = CLOCK()
        interval = [begin,begin+1000*MS]
        lifecycle.send(['open',binding,token,1,begin,interval])
        parts = []
        brackets = []
        queued = {token:deque([stream.readline for _ in range(3)])}
        def part():
            read = queued[token].popleft()
            lo = CLOCK()
            payload = read()
            hi = CLOCK()
            brackets.append([lo,hi])
            parts.append(payload.hex())
        # Opaque queued target owns three reads; admission is observed before the first one.
        snapshot = CLOCK()
        receipt = [binding[1],binding[2],'B',token,len(queued[token]),begin,1]
        rows = [['B',owner,len(pending),receipt] for owner,pending in queued.items()]
        lifecycle.send(['progress',binding,token,2,snapshot,None])
        evidence.send([binding,token,interval,snapshot,rows])
        part()
        await_time(snapshot+span*MS//2)
        part()
        await_time(snapshot+span*MS)
        part()
        del queued[token]
        end = CLOCK()
    lifecycle.send(['finish',binding,token,3,end,None])
    lane.send([token,parts])
    control.send(dict(token=token,begin=begin,end=end,contents=parts,reads=brackets))


def receiver(control, direct, prediction):
    binding,token = ready(control)
    def guard():
        return ConsumerGuard(binding,token,evidence_profile=CONSUMER_PROFILE,
                             period_ns=PLAN['period_ms']*MS,max_age_ns=PLAN['max_age_ms']*MS)
    full,loss = guard(),guard()
    events = []
    delivery = usage = None
    use_due = None
    limit = CLOCK()+2_000*MS
    while CLOCK()<limit and usage is None:
        now = CLOCK()
        if use_due is not None and now>=use_due:
            usage = {'at':now,'direct':full.use(now),'loss':loss.use(now)}
            break
        pipes = [direct] if delivery is not None else [direct,prediction]
        bound = limit if use_due is None else min(limit,use_due)
        # A long Windows pipe wait can overshoot the independent use timer.
        # Short sleeps preserve a responsive consumer without spinning.
        channels = wait(pipes,timeout=0)
        if not channels:
            time.sleep(min(.00025,max(0,(bound-now)/1e9)))
        for channel in channels:
            event = channel.recv()
            arrived = CLOCK()
            if channel==direct:
                kind,key,task,seq,source,interval = event
                args = dict(kind=kind,binding=key,task_token=task,seq=seq,source_ns=source,
                            received_ns=arrived,interval=interval)
                full.lifecycle(**args)
                if kind!='finish':
                    loss.lifecycle(**args)
                events.append([arrived,event])
            else:
                row,task,issued,snapshot = event
                args = dict(task_token=task,issued_ns=issued,received_ns=arrived)
                delivery = {'at':arrived,'issued':issued,'row':row,'token':task,
                            'direct':full.receive(row,**args),'loss':loss.receive(row,**args)}
                use_due = snapshot+PLAN['use_after_snapshot_ms']*MS
    control.send(dict(binding=binding,token=token,lifecycle=events,delivery=delivery,use=usage))


def episode(idx,span,dest,commit,pins,folder):
    ctx = multiprocessing.get_context('spawn')
    def pipe():
        pair = ctx.Pipe()
        for conn in pair:
            cleanup.callback(conn.close)
        return pair
    with ExitStack() as cleanup:
        ca,cchild = pipe()
        sv,schild = pipe()
        rx,rchild = pipe()
        lc,ls = pipe()
        life_r,life_s = pipe()
        evidence_r,evidence_s = pipe()
        prediction_r,prediction_s = pipe()
        file = Path(folder)/'sample.bin'
        file.write_bytes(b''.join(CONTENTS))
        children = [ctx.Process(target=fn,args=args) for fn,args in (
            (caller,(cchild,lc)),(service,(schild,ls,life_s,evidence_s,str(file))),
            (receiver,(rchild,life_r,prediction_r)))]
        for proc in children:
            proc.start()
            cleanup.callback(proc.join,3)
            cleanup.callback(proc.terminate)
        clocks = {}
        for role,conn in [('caller',ca),('service',sv),('receiver',rx)]:
            if not conn.poll(12):
                raise TimeoutError(role+' startup')
            clocks[role] = conn.recv()
        if (len({r['role_pid'] for r in clocks.values()})!=3 or
                any('QueryPerformanceCounter' not in r['implementation'] for r in clocks.values())):
            raise RuntimeError('same-host Windows QPC required')
        sid,epoch,token = (uuid.uuid4().hex for _ in range(3))
        binding = ['local-service',sid,epoch,'booked/'+token,'same-host-Windows-QPC']
        rx.send([binding,token])
        sv.send([binding,token,span])
        ca.send([binding,token])
        if not evidence_r.poll(3):
            raise TimeoutError('no source snapshot')
        key,task,interval,snapshot,rows = evidence_r.recv()
        available = CLOCK()
        producer = Guard(*binding,token,max_age_ns=PLAN['max_age_ms']*MS,
                         evidence_profile=LOCAL_PROFILE,context_phases=('q3','q5'))
        producer.card(binding=key,task_token=task,ticket='exercise',mechanisms=('inventory','readout'),
                      start_ns=interval[0],end_ns=interval[1],available_ns=available,work_token=task)
        producer.snapshot(binding=key,source_ns=snapshot,available_ns=available,revision=1,items=rows)
        row = producer.decide(CLOCK())
        issued = CLOCK()
        await_time(snapshot+PLAN['delivery_after_snapshot_ms']*MS)
        predicted_send = CLOCK()
        prediction_s.send([row,token,issued,snapshot])
        if not rx.poll(4):
            raise TimeoutError('no receiver record')
        out = rx.recv()
        pred_hash = store(dest/f'pred-{idx:02}.json',
            dict(index=idx,commit=commit,registration=pins,clocks=clocks,receiver=out,producer={
                'available':available,'snapshot':snapshot,'issued':issued,'send':predicted_send,
                'binding':key,'target':task,'interval':interval,'items':rows,'row':row}))
        fixed = time.time_ns()
        if not sv.poll(4) or not ca.poll(4):
            raise TimeoutError('no independent reference')
        source,client = sv.recv(),ca.recv()
        store(dest/f'ref-{idx:02}.json',dict(index=idx,pred_sha256=pred_hash,service=source,caller=client,
                                             prediction_fixed_utc_ns=fixed,ref_opened_utc_ns=time.time_ns()))


def main(commit):
    if len(commit)!=40 or any(c not in 'abcdef0123456789' for c in commit):
        raise ValueError('published registration commit required')
    raw=(HERE/'registration.json').read_bytes()
    for name,pin in json.loads(raw)['sha256'].items():
        if sha256((HERE.parent/name).read_bytes()).hexdigest()!=pin:
            raise ValueError('registration mismatch: '+name)
    dest=HERE/'measured'
    dest.mkdir()
    for idx,span in enumerate(schedule()):
        store(dest/f'start-{idx:02}.json',{'index':idx,'pacing_ms':span,'utc_ns':time.time_ns()})
        try:
            with tempfile.TemporaryDirectory() as working:
                episode(idx,span,dest,commit,sha256(raw).hexdigest(),working)
        except Exception as exc:
            store(dest/f'failed-{idx:02}.json',{'type':type(exc).__name__,'message':str(exc)})
            raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--published-commit',required=True)
    main(parser.parse_args().published_commit)
