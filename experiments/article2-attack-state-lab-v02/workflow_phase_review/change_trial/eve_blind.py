"""Precommitted assignment on an isolated guest. The estimator only sees the local prefix."""
from contextlib import ExitStack
from pathlib import Path
import os
import sys
from uuid import uuid4

from . import eve_mandate as m, eve_serial as s, run
from ..evaluate import require
from ..task_accumulation import infer


PLAN = 'fd1f812e6f1e0a51517999b5060a9d21dc695f87'
PUBLIC = ('session','tasks','resource')
SCOPE = ('session','task','version','operation','resource')


class Consumer(m.Ledger):
    script_name = 'eve_blind_peer.py'
    sessions = 96

    def public(self):
        def read():
            raw = self.out.readline(2048)
            require(raw.endswith('\n'), 'missing public enrollment')
            return run.parse(raw.encode())
        jobs = [read() for _ in range(self.sessions)]
        pin = read()
        require(set(pin)=={'truth_sha256'} and len(pin['truth_sha256'])==64, 'missing commitment')
        return jobs, pin['truth_sha256']

    def reveal(self, folder, pin):
        self.archive(folder/'journal.jsonl')
        for name in ('truth.jsonl','final.jsonl'):
            with self.sftp.file(self.folder+'/'+name, 'rb') as raw:
                data = raw.read()
                if name == 'truth.jsonl':
                    require(run.digest(data)==pin, 'assignment changed')
                (folder/name).write_bytes(data)


def enroll(jobs, size=96):
    require(len(jobs)==size and len({j['session'] for j in jobs})==size
            and len({t for j in jobs for t in j['tasks']})==2*size, 'duplicate enrollment')
    for job in jobs:
        require(set(job)==set(PUBLIC) and job['resource'] in ('directory','file') and len(job['tasks'])==2,
                'unexpected input to coordinator')


def echoed(request, answer, peer, protocol):
    skip = getattr(protocol, 'PRIVATE_FIELDS', ('data','approved','alternate')) if peer=='consumer' else ()
    return all(answer[k]==v for k,v in request.items() if k not in skip)


def perform(jobs, call, now, save, *, protocol=None):
    enroll(jobs,getattr(protocol,'SESSIONS',96))
    for job in jobs:
        keys = [dict(session=job['session'], task=t) for t in job['tasks']]
        for version in (1,2):
            opened = [call('reader',dict(k, op='begin', resource=job['resource'])) for k in keys]
            grants = [protocol.register(call,r) for r in opened] if protocol else None
            prefixes = [[],[]]
            for part in (1,2,3):
                for lane, key in enumerate(keys):
                    read = call('reader',dict(key,op='deliver'))
                    r = read['reply']
                    identity = dict(key,version=version,operation=opened[lane]['reply']['operation'],
                                    resource=job['resource'])
                    require(all(identity[k]==r[k] for k in SCOPE) and r['parts']==part, 'operation mismatch')
                    request = dict(identity, part=part, data=r['data'])
                    if protocol:
                        request.update(protocol.destinations(grants[lane]))
                    write = call('consumer',request)
                    if part==3:
                        continue
                    prefixes[lane].append((read,write))
                    if part==2:
                        tick = now()
                        if protocol:
                            wire = run.encode(protocol.predict(identity,prefixes[lane],grants[lane],tick,s.TTL))
                        else:
                            wire = run.encode(infer(identity,prefixes[lane],tick,s.TTL))
                        issued = now()
                        estimate = run.parse(wire)
                        received = now()
                        save(dict(**identity, start_ns=opened[lane]['sent_ns'], tick_ns=tick,
                                  issued_ns=issued, received_ns=received, estimate=estimate))
        for key in keys:
            call('reader',dict(key,op='close'))


def execute(folder, dmz, internal, *, protocol=None, registry=None):
    hosts = (dmz,internal,registry) if protocol else (dmz,internal)
    pins = [c.get_transport().get_remote_server_key().asbytes() for c in hosts]
    require(len(set(pins))==len(hosts), 'distinct registered guests required')
    folder.mkdir(exist_ok=False)
    ident = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/')+ident
    timer = run.local_clock(domain,ident).now_ns
    with ExitStack() as stack:
        consumer = (protocol.Consumer if protocol else Consumer)(stack,dmz)
        reader = s.Peer(stack,internal)
        channels = dict(consumer=consumer,reader=reader)
        if protocol:
            channels['registry'] = protocol.Registry(stack,registry)
        jobs, pin = consumer.public()
        enroll(jobs,getattr(protocol,'SESSIONS',96))
        plan = protocol.PLAN if protocol else PLAN
        (folder/'public.json').write_bytes(run.encode(dict(jobs=jobs,truth_sha256=pin,plan=plan,domain=domain)))
        print('committed assignments',pin,flush=True)
        predictions = folder/'predictions.jsonl'
        with (folder/'calls.jsonl').open('xb') as calls, predictions.open('xb') as ticks:
            count = 0

            def call(peer, req):
                request = dict(req,nonce=uuid4().hex)
                sent = timer()
                answer = channels[peer].call(request)
                row = dict(peer=peer,request=request,reply=answer,sent_ns=sent,arrived_ns=timer())
                require(echoed(request,answer,peer,protocol),'channel mismatch')
                calls.write(run.encode(row))
                return row

            def save(prediction):
                nonlocal count
                ticks.write(run.encode(prediction))
                ticks.flush()
                count += 1
                if count%128==0:
                    print(count,'predictions',flush=True)

            perform(jobs,call,timer,save,protocol=protocol)
            os.fsync(ticks.fileno())
        frozen = dict(predictions_sha256=run.digest(predictions.read_bytes()), frozen_ns=timer(),
                      calls_sha256=run.digest((folder/'calls.jsonl').read_bytes()))
        (folder/'frozen.json').write_bytes(run.encode(frozen))
        print('frozen before disclosure',frozen['predictions_sha256'],flush=True)
        reader.archive(folder/'reader.jsonl')
        if protocol:
            channels['registry'].archive(folder/'permissions.jsonl')
        consumer.reveal(folder,pin)
