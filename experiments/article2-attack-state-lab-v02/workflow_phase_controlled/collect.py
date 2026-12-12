"""Acquire ordinary local operations with physically separate reference and delivery processes."""
import argparse
from contextlib import ExitStack
import gzip
from hashlib import sha256
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import time
import uuid

from workflow_phase_benign_control.collect import attestation, nap_until
from workflow_phase_review.stream import PhaseStream
from workflow_queue_lineage.stream import PERIOD_NS
from .design import ARMS, HERE, LAB, MS, TICKS, canonical, digest, observations, schedule

CLOCK = time.perf_counter_ns


def caller(command, lane):
    command.send(attestation('caller'))
    task, ticket, resource, origin = command.recv()
    nap_until(origin+48*MS)
    before = CLOCK()
    lane.send((task, ticket, resource))
    after_send = CLOCK()
    confirmed_task, contents = lane.recv()
    returned = CLOCK()
    command.send({'task':confirmed_task,'ticket':ticket,'before':before,'after_send':after_send,
                  'returned':returned,'contents':contents})


def receive(pipe):
    pipe.send(attestation('receiver'))
    deliveries = []
    while True:
        message = pipe.recv()
        arrived = CLOCK()
        if message is None:
            pipe.send(deliveries)
            return
        deliveries.append([arrived,*message])


def setup_shop(folder):
    for name, entries in [('shelf',('west','north','east')), ('index',('red','blue','green'))]:
        (folder/name).mkdir()
        for entry in entries:
            (folder/name/entry).write_text('ordinary local test item',encoding='utf-8')
    (folder/'sample').write_bytes(b'basenextlast')
    (folder/'indicator').write_bytes(b'allowed')
    (folder/'mailbox').write_bytes(b'accepted')


def read_part(folder, name, part):
    path = folder / name
    if name in ('shelf','index'):
        return sorted(item.name for item in path.iterdir())[part]
    with path.open('rb') as source:
        if name=='sample':
            source.seek(4*part)
            return source.read(4).decode('ascii')
        return source.read().decode('ascii')


def shop(command, lane, events, folder):
    command.send(attestation('service'))
    sid, epoch, expected_task, origin = command.recv()
    task,ticket,resource = lane.recv()
    if task!=expected_task or ticket not in ('routine','exercise') or resource not in (
            'shelf','sample','index','indicator','mailbox'):
        raise ValueError('invalid single task booking')
    start = CLOCK()
    code = 'A' if resource in ('shelf','index') else 'B'
    receipt = [sid,epoch,code,task,3,start,1]
    card = {'ticket':ticket,'destination':resource,'slots':1,'task':task,'start':start,
            'expires':origin+(TICKS+1)*PERIOD_NS}
    events.send(('card',card))
    contents = []
    depth, revision = 3, 1
    for part in range(3):
        while CLOCK()<start+(45*(part+1))*MS:
            stamp = CLOCK()
            events.send(('snapshot',[revision,stamp,[[code,task,depth,receipt]]]))
            time.sleep(.003)
        contents.append(read_part(folder,resource,part))
        depth -= 1
        revision += 1
    end = CLOCK()
    lane.send((task,contents))
    while CLOCK()<origin+TICKS*PERIOD_NS:
        events.send(('snapshot',[revision,CLOCK(),[]]))
        time.sleep(.003)
    command.send({'task':task,'start':start,'end':end})


def make_stream(metadata, emit):
    return PhaseStream('local-enrolled',metadata['sid'],metadata['epoch'],metadata['scope'],
                       metadata['boot'],metadata['origin'],emit)


def feed(stream,arm,item,now,metadata):
    kind, data = item
    if kind=='card':
        if data['task'] != metadata['task']:
            raise ValueError('wrong dispatch token')
        statements = observations(arm,data,metadata['task'],metadata['other'])
        for name,token in statements:
            witness = {'type':'witness','binding':stream.binding,'task_binding':stream.key,'kind':name,
                       'start_ns':data['start'],'end_ns':data['expires'],
                       'evidence_id':digest([data,name,token])}
            if token is not None:
                witness['work_token']=token
            status = stream.ingest(witness,now)
            if status!='queued':
                raise ValueError(status)
    elif kind=='snapshot':
        revision,source,items = data
        status = stream.ingest({'type':'snapshot','binding':stream.binding,'revision':revision,
                                'source_ns':source,'items':items,'complete':True},now)
        if status!='queued':
            raise ValueError(status)
    else:
        raise ValueError('unexpected operational evidence')


def poll_event(events, timeout):
    """A closed publications pipe is readable on Windows; timer decisions still continue."""
    try:
        if events.poll(timeout):
            return events.recv(), True
    except (EOFError, BrokenPipeError):
        return None, False
    return None, True


def observe(events, receiver, metadata, arm_order):
    streams = {}
    journal = []
    for arm in arm_order:
        def emit(row, mode=arm):
            receiver.send([mode,CLOCK(),row])
        streams[arm] = make_stream(metadata,emit)
    final = metadata['origin']+TICKS*PERIOD_NS
    open_feed = True
    while True:
        now = CLOCK()
        for stream in streams.values():
            stream.advance(min(now,final))
        if now>=final:
            break
        if not open_feed:
            nap_until(min(final,*(s.next_tick for s in streams.values())))
            continue
        item,open_feed = poll_event(events,.0005)
        if item is not None:
            ing = CLOCK()
            if ing>=final:
                continue
            journal.append([ing,item])
            for arm, stream in streams.items():
                feed(stream,arm,item,ing,metadata)
    receiver.send(None)
    if not receiver.poll(8):
        raise RuntimeError('missing collector receipt')
    return journal,receiver.recv()


def acquire(index, order, folder, output, commit, registration):
    ctx = multiprocessing.get_context('spawn')
    task,sid,epoch,foreign = [uuid.uuid4().hex for _ in range(4)]
    setup_shop(folder)
    os.environ['LAB02_QPC_TRANSFER_DIRECTORY']=str(folder)
    own = attestation('observer')
    ca, cchild = ctx.Pipe()
    sc, schild = ctx.Pipe()
    rc, rchild = ctx.Pipe()
    ce, se = ctx.Pipe()
    read, write = ctx.Pipe(duplex=False)
    with ExitStack() as clean:
        for endpoint in (ca,cchild,sc,schild,rc,rchild,ce,se,read,write):
            clean.callback(endpoint.close)
        for fn,args in [(caller,(cchild,ce)),(shop,(schild,se,write,folder)),(receive,(rchild,))]:
            proc = ctx.Process(target=fn,args=args)
            proc.start()
            clean.callback(proc.join,3)
            clean.callback(proc.terminate)
        for child_endpoint in (cchild,schild,rchild,ce,se,write):
            child_endpoint.close()
        if not all(pipe.poll(12) for pipe in (ca,sc,rc)):
            raise RuntimeError('separate processes failed to arm')
        clocks = [own,ca.recv(),sc.recv(),rc.recv()]
        if len({(c['boot_domain_sha256'],c['implementation'],c['nominal_resolution_s']) for c in clocks})!=1:
            raise ValueError('incompatible clock domains')
        origin = CLOCK()+60*MS
        metadata = {'sid':sid,'epoch':epoch,'task':task,'other':foreign,'origin':origin,
                    'scope':'local-booking/'+task,'boot':'QPC/'+own['boot_domain_sha256']}
        sc.send((sid,epoch,task,origin))
        ca.send((task,*order,origin))
        rotation = index%len(ARMS)
        arms = ARMS[rotation:]+ARMS[:rotation]
        journal,delivery = observe(read,rc,metadata,arms)
        stamp = {'index':index,'metadata':metadata,'clocks':clocks,'arm_order':list(arms),
                 'events':journal,'deliveries':delivery,'publication_commit':commit,'registration_sha256':registration}
        # Pin on disk before asking the caller or dispatcher for a reference.
        sealed = canonical(stamp)
        with (output/f'pred-{index:02}.json.gz').open('xb') as f:
            f.write(gzip.compress(sealed,mtime=0))
        fixed = time.time_ns()
        if not (ca.poll(8) and sc.poll(8)):
            raise RuntimeError('cannot confirm completed local call')
        truth = {'caller':ca.recv(),'execution':sc.recv(),'prediction_sha256':sha256(sealed).hexdigest(),
                 'prediction_fixed_utc_ns':fixed,'reference_opened_utc_ns':time.time_ns()}
        with (output/f'ref-{index:02}.json').open('xb') as f:
            f.write(canonical(truth))


def main(commit):
    if len(commit)!=40 or any(c not in '0123456789abcdef' for c in commit):
        raise ValueError('supply the verified GitHub registration commit')
    reg = (HERE/'registration.json').read_bytes()
    for f, pin in json.loads(reg)['sha256'].items():
        if sha256((LAB/f).read_bytes()).hexdigest()!=pin:
            raise ValueError('preregistered bytes changed: '+f)
    output = HERE/'measured-v2'
    output.mkdir()
    for i, order in enumerate(schedule()):
        (output/f'start-{i:02}.json').write_bytes(canonical({'index':i,'start_utc_ns':time.time_ns()}))
        try:
            with tempfile.TemporaryDirectory() as work:
                acquire(i,order,Path(work),output,commit,sha256(reg).hexdigest())
        except Exception as exc:
            (output/f'failed-{i:02}.json').write_bytes(canonical({'exception':type(exc).__name__,'error':str(exc)}))
            raise


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--published-commit',required=True)
    main(parser.parse_args().published_commit)
