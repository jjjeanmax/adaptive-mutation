"""Passively evaluate real concurrent local jobs against blinded, two-candidate cards."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import gzip
from hashlib import sha256
import json
import multiprocessing
import os
from pathlib import Path
import random
import tempfile
from threading import Lock
import time
import uuid

from workflow_phase_benign_control.collect import attestation, nap_until
from workflow_phase_controlled.collect import poll_event, read_part, receive, setup_shop
from workflow_phase_controlled.design import canonical
from .estimator import Guard, LOCAL_PROFILE

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
PLAN=json.loads((HERE/'protocol.json').read_bytes())
ARMS=tuple(PLAN['arms'])
MS=1_000_000
PERIOD=PLAN['period_ms']*MS
TICKS=PLAN['ticks']
CLOCK=time.perf_counter_ns


def schedule():
    order=['shelf','sample']*(PLAN['n']//2)
    random.Random(PLAN['seed']).shuffle(order)
    return order


def caller(command, lane):
    command.send(attestation('caller'))
    task,resource,origin=command.recv()
    nap_until(origin+48*MS)
    enter=CLOCK()
    lane.send((task,resource))
    after_send=CLOCK()
    reply_task,parts=lane.recv()
    returned=CLOCK()
    command.send({'task':reply_task,'enter':enter,'after_send':after_send,'returned':returned,'parts':parts})


def service(command, lane, feed, folder):
    command.send(attestation('service'))
    sid,epoch,target,other,origin=command.recv()
    token,name=lane.recv()
    if token!=target or name not in ('shelf','sample'):
        raise ValueError('unrecognized physical request')
    code='A' if name=='shelf' else 'B'
    lock=Lock()
    pending={}
    journal={}
    revision=0
    def job(task,offset,step):
        nonlocal revision
        nap_until(offset)
        with lock:
            begin=CLOCK()
            revision+=1
            proof=[sid,epoch,code,task,3,begin,revision]
            pending[task]=[code,task,3,proof]
        parts=[]
        for i in range(3):
            nap_until(begin+(i+1)*step*MS)
            parts.append(read_part(folder,name,i))
            with lock:
                revision+=1
                if i==2:
                    del pending[task]
                    end=CLOCK()
                    journal[task]={'begin':begin,'end':end,'parts':parts.copy()}
                else:
                    pending[task]=[code,task,2-i,proof]
        return task,parts
    feed.send(['card',{'start':CLOCK(),'end':origin+(TICKS+1)*PERIOD}])
    with ThreadPoolExecutor(max_workers=2) as pool:
        # The background starts first and stays in the queue beyond target return.
        background=pool.submit(job,other,CLOCK(),78)
        chosen=pool.submit(job,target,CLOCK()+4*MS,48)
        target_ack=False
        while CLOCK()<origin+TICKS*PERIOD:
            if not target_ack and chosen.done():
                lane.send(chosen.result())
                feed.send(['finish',[target,journal[target]['end']]])
                target_ack=True
            with lock:
                stamp=CLOCK()
                state=[revision,stamp,list(pending.values())]
            feed.send(['snapshot',state])
            time.sleep(.003)
        if not target_ack:
            lane.send(chosen.result())
            feed.send(['finish',[target,journal[target]['end']]])
        background.result()
    command.send(journal)


def build(meta):
    return Guard(*meta['binding'],meta['token'],max_age_ns=PLAN['max_age_ms']*MS,
                 evidence_profile=LOCAL_PROFILE,context_phases=('q3','q5'))


def apply(guard,arm,item,available,meta,mode='full'):
    binding=meta['binding']
    kind,value=item
    if kind=='card':
        if arm!='no_card':
            guard.card(binding=binding,task_token=meta['token'],ticket='exercise',
                       mechanisms=('inventory','readout'),start_ns=value['start'],end_ns=value['end'],
                       available_ns=available,work_token=meta['other'] if arm=='wrong_link' else meta['token'])
    elif kind=='snapshot':
        if mode=='context':
            return
        revision,source,items=value
        if arm=='sensor_gap' and 92*MS<=source-meta['origin']<170*MS:
            return
        if arm=='missing_target_receipt':
            items=[[code,token,depth,None if token==meta['token'] else receipt]
                   for code,token,depth,receipt in items]
        guard.snapshot(binding=binding,source_ns=source,available_ns=available,revision=revision,
                       items=items,complete=True)
    elif kind=='finish':
        if arm!='no_finish':
            guard.finish(binding=binding,task_token=value[0],source_ns=value[1],available_ns=available)
    else:
        raise ValueError('unknown channel')


def observe(events, receiver, meta, rotation):
    order=ARMS[rotation:]+ARMS[:rotation]
    streams={(arm,mode):build(meta) for arm in order for mode in ('full','context')}
    grid=1
    journal=[]
    open_feed=True
    while grid<=TICKS:
        cutoff=meta['origin']+grid*PERIOD
        if CLOCK()>=cutoff:
            modes=('full','context') if (grid+rotation)%2 else ('context','full')
            for arm in order:
                for mode in modes:
                    row=streams[arm,mode].decide(cutoff)
                    receiver.send([arm,mode,CLOCK(),row])
            grid+=1
            continue
        if not open_feed:
            nap_until(cutoff)
            continue
        event,open_feed=poll_event(events,.0005)
        if event is None:
            continue
        arrival=CLOCK()
        journal.append([arrival,event])
        for (arm,mode),guard in streams.items():
            apply(guard,arm,event,arrival,meta,mode)
    receiver.send(None)
    if not receiver.poll(8):
        raise ValueError('missing receiver')
    return journal,receiver.recv()


def episode(idx,name,folder,dest,commit,registration):
    ctx=multiprocessing.get_context('spawn')
    token,other,sid,epoch=[uuid.uuid4().hex for _ in range(4)]
    setup_shop(folder)
    os.environ['LAB02_QPC_TRANSFER_DIRECTORY']=str(folder)
    own=attestation('observer')
    ca,child_c=ctx.Pipe()
    sc,child_s=ctx.Pipe()
    rc,child_r=ctx.Pipe()
    lc,ls=ctx.Pipe()
    events,sender=ctx.Pipe(duplex=False)
    with ExitStack() as clean:
        for e in (ca,child_c,sc,child_s,rc,child_r,lc,ls,events,sender):
            clean.callback(e.close)
        for target,args in [(caller,(child_c,lc)),(service,(child_s,ls,sender,folder)),(receive,(child_r,))]:
            proc=ctx.Process(target=target,args=args)
            proc.start()
            clean.callback(proc.join,3)
            clean.callback(proc.terminate)
        for end in (child_c,child_s,child_r,lc,ls,sender):
            end.close()
        if not all(p.poll(12) for p in (ca,sc,rc)):
            raise RuntimeError('missing READY')
        clocks=[own,ca.recv(),sc.recv(),rc.recv()]
        if len({(c['boot_domain_sha256'],c['implementation'],c['nominal_resolution_s']) for c in clocks})!=1:
            raise ValueError('clock domains differ')
        origin=CLOCK()+65*MS
        meta={'binding':['local-enrolled',sid,epoch,'booked/'+token,'QPC/'+own['boot_domain_sha256']],
              'origin':origin,'token':token,'other':other}
        sc.send((sid,epoch,token,other,origin))
        ca.send((token,name,origin))
        journal,delivered=observe(events,rc,meta,idx%len(ARMS))
        immutable=canonical({'index':idx,'metadata':meta,'clocks':clocks,'events':journal,'deliveries':delivered,
                             'commit':commit,'registration_sha256':registration})
        with (dest/f'pred-{idx:02}.json.gz').open('xb') as f:
            f.write(gzip.compress(immutable,mtime=0))
        fixed=time.time_ns()
        if not all(p.poll(8) for p in (ca,sc)):
            raise RuntimeError('unavailable source pair')
        records={'caller':ca.recv(),'service':sc.recv(),'fixed_utc_ns':fixed,'opened_utc_ns':time.time_ns(),
                 'pred_sha256':sha256(immutable).hexdigest()}
        with (dest/f'ref-{idx:02}.json').open('xb') as f:
            f.write(canonical(records))


def main(commit):
    if len(commit)!=40 or any(c not in '0123456789abcdef' for c in commit):
        raise ValueError('verified published commit required')
    reg=(HERE/'registration.json').read_bytes()
    for path,pin in json.loads(reg)['sha256'].items():
        if sha256((LAB/path).read_bytes()).hexdigest()!=pin:
            raise ValueError('registered bytes differ: '+path)
    dest=HERE/'measured'
    dest.mkdir()
    for idx,resource in enumerate(schedule()):
        (dest/f'start-{idx:02}.json').write_bytes(canonical({'index':idx,'utc_ns':time.time_ns()}))
        try:
            with tempfile.TemporaryDirectory() as work:
                episode(idx,resource,Path(work),dest,commit,sha256(reg).hexdigest())
        except Exception as exc:
            (dest/f'failed-{idx:02}.json').write_bytes(canonical({'type':type(exc).__name__,'message':str(exc)}))
            raise


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--published-commit',required=True)
    main(parser.parse_args().published_commit)
