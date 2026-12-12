"""Registered control using one explicitly permitted local file-service task per session."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
import contextlib
from hashlib import sha256
import gzip
import json
import multiprocessing
import os
from pathlib import Path
import random
import tempfile
from threading import Lock
import time
import uuid

from workflow_phase_review.stream import PhaseStream
from workflow_queue_lineage.stream import PERIOD_NS
from workflow_queue_transfer_review.collect_qpc import attest


HERE = Path(__file__).resolve().parent
LAB = HERE.parent
MS = 1_000_000
TICKS = 24
ARMS = ('registered', 'unavailable', 'wrong_scope')
CLOCK = time.perf_counter_ns


def nap_until(t):
    remaining = t - CLOCK()
    if remaining > 0:
        time.sleep(remaining / 1e9)


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',',':'), allow_nan=False).encode()


def attestation(role):
    attest(role)
    return json.loads((Path(os.environ['LAB02_QPC_TRANSFER_DIRECTORY']) / f'{role}.json').read_bytes())


def caller(pipe):
    pipe.send(attestation('caller'))
    task, origin = pipe.recv()
    nap_until(origin + 35*MS)
    lo = CLOCK()
    pipe.send(task)
    inner = CLOCK()
    acknowledged, checks = pipe.recv()
    end = CLOCK()
    if task != acknowledged:
        raise ValueError('wrong service task')
    pipe.send({'task':task,'lo':lo,'inner':inner,'end':end,'checks':checks})


def receiver(pipe):
    pipe.send(attestation('receiver'))
    rows = []
    while True:
        row = pipe.recv()
        received = CLOCK()
        if row is None:
            pipe.send(rows)
            return
        rows.append([received,*row])


def serve(pipe, folder, task, sid, epoch, lock, state, marks):
    if pipe.recv() != task:
        raise ValueError('unauthorized task')
    token, code = task['request_token'],task['code']
    with lock:
        first = CLOCK()
        proof = [sid,epoch,code,token,3,first,1]
        state[:] = [1,[[code,token,3,proof]]]
    checks = []
    for i,offset in enumerate((55,135,220)):
        nap_until(first+offset*MS)
        if code=='A':
            checks.append(sorted(p.name for p in (folder/'catalog').iterdir()))
        else:
            with (folder/'pages.bin').open('rb') as f:
                f.seek(i*4)
                checks.append(f.read(4).hex())
        with lock:
            stamp = CLOCK()
            depth = 2-i
            state[:] = [2+i,[[code,token,depth,proof]] if depth else []]
    marks.extend([first,stamp])
    pipe.send((task,checks))


def capture(i, folder):
    sid,epoch,token = [uuid.uuid4().hex for _ in range(3)]
    code = ('A','B')[i%2]
    task = dict(request_token=token,code=code,resource='catalog' if code=='A' else 'pages.bin')
    scope = f'local-files/{task["resource"]}/{token}'
    (folder/'catalog').mkdir()
    for j in ('one','two','three'):
        (folder/'catalog'/j).write_bytes(b'local-control')
    (folder/'pages.bin').write_bytes(b'000011112222')
    os.environ['LAB02_QPC_TRANSFER_DIRECTORY']=str(folder)
    own = attestation('service')
    boot = 'QPC/' + own['boot_domain_sha256']
    ctx = multiprocessing.get_context('spawn')
    with contextlib.ExitStack() as clean:
        main_c,child_c = ctx.Pipe()
        main_r,child_r = ctx.Pipe()
        for fn,parent,child in ((caller,main_c,child_c),(receiver,main_r,child_r)):
            proc = ctx.Process(target=fn,args=(child,))
            proc.start()
            clean.callback(proc.join,3)
            clean.callback(proc.terminate)
            clean.callback(parent.close)
            child.close()
        if not (main_c.poll(10) and main_r.poll(10)):
            raise RuntimeError('client/receiver failed to arm')
        attestations = [own, main_c.recv(), main_r.recv()]
        if len({(a['implementation'],a['boot_domain_sha256'],a['nominal_resolution_s']) for a in attestations})!=1:
            raise ValueError('different clock domains')
        streams, witnesses, marks, reads = {}, {}, [], []
        origin = CLOCK()+100*MS
        arms = ARMS[i%3:] + ARMS[:i%3]
        for arm in arms:
            def emit(row, mode=arm):
                main_r.send([mode,CLOCK(),row])
            streams[arm] = PhaseStream('enrolled-local-client',sid,epoch,scope,boot,origin,emit)
        key = list(streams['registered'].key)
        permit = {'key':key,'task':task,'start_ns':origin,'end_ns':origin+285*MS,
                  'created_ns':CLOCK(),'issuer':'registered-local-task-owner'}
        if permit['created_ns'] >= origin:
            raise RuntimeError('permit must precede enrollment')
        permit_id = 'permit/' + sha256(canonical(permit)).hexdigest()
        lock, state = Lock(), [0,[]]
        with ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(serve,main_c,folder,task,sid,epoch,lock,state,marks)
            main_c.send((task,origin))
            nap_until(origin)
            final = origin+TICKS*PERIOD_NS
            interval = origin
            accepted = None
            while True:
                now = CLOCK()
                for stream in streams.values():
                    stream.advance(min(now,final))
                if now >= final:
                    break
                if accepted is None and now >= origin + 110*MS:
                    accepted = now
                    for arm in arms:
                        if arm=='unavailable':
                            continue
                        task_key = key if arm=='registered' else [*key[:3],scope+'/other',key[4]]
                        stream = streams[arm]
                        message = {'type':'witness','binding':stream.binding,'task_binding':task_key,
                                   'kind':'benign_exclusive_task','start_ns':permit['start_ns'],
                                   'end_ns':permit['end_ns'],'evidence_id':permit_id}
                        witnesses[arm] = stream.ingest(message,now)
                if now < interval:
                    nap_until(min(interval,final,*[s.next_tick for s in streams.values()]))
                    continue
                with lock:
                    rev,items = state
                    source = CLOCK()
                interval = now+3*MS
                ingress = CLOCK()
                if ingress >= final:
                    continue
                reads.append([rev,source,ingress,items])
                for stream in streams.values():
                    status=stream.ingest({'type':'snapshot','binding':stream.binding,'revision':rev,
                                         'source_ns':source,'items':items,'complete':True},ingress)
                    if status!='queued':
                        raise ValueError(status)
            server.result(timeout=5)
        main_r.send(None)
        if not (main_r.poll(5) and main_c.poll(5)):
            raise RuntimeError('missing client or receiver record')
        return {'component':i,'sid':sid,'epoch':epoch,'origin':origin,'permit':permit,'permit_id':permit_id,
                'admission_ns':accepted,'admission_status':witnesses,'clock_attestations':attestations,
                'service_interval':marks,'client':main_c.recv(),'reads':reads,'external':main_r.recv()}


def main(commit):
    if len(commit)!=40 or any(c not in '0123456789abcdef' for c in commit):
        raise ValueError('supply the externally published registration commit')
    registration = (HERE/'registration.json').read_bytes()
    for name,pin in json.loads(registration)['files'].items():
        if sha256((LAB/name).read_bytes()).hexdigest()!=pin:
            raise ValueError('registered input changed: '+name)
    target=HERE/'measured'
    target.mkdir()
    order=list(range(12))
    random.Random(273601).shuffle(order)
    for i in order:
        start=time.time_ns()
        try:
            with tempfile.TemporaryDirectory() as work:
                g=capture(i,Path(work))
            g.update(utc_bracket=[start,time.time_ns()],registration_sha256=sha256(registration).hexdigest(),
                     publication_commit=commit)
            with gzip.open(target/f'g{i:02}.json.gz','xb') as f:
                f.write(canonical(g))
        except Exception as exc:
            (target/f'failed-g{i:02}.json').write_text(repr(exc),encoding='utf-8')
            raise


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--published-commit',required=True)
    main(parser.parse_args().published_commit)
