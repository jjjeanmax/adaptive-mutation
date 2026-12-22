"""Precommitted live repeat with missing-link recovery. Separate from the first collector."""
from contextlib import ExitStack
from hashlib import sha256
import os
import sys
from uuid import uuid4

if __package__:
    from .collect import Peer, identity, sealed, HERE, run, check
    from .sensitivity import recover
else:
    from collect import Peer, identity, sealed, HERE, run, check
    from sensitivity import recover

PLAN = '75f02d88dea01ff12fdb656dae99560b3d5bceef'
FILES = ('observer.py','guest.py','collect.py','sensitivity.py','repeat.py')


def process(coord,call,now,predictions):
    source = call('source',coord)
    terms = {k:source['reply'][k] for k in ('tickets','expected')}
    worker = call('worker',coord,**terms)
    audit = call('audit',coord)
    tick = now()
    check(audit['arrived_ns']<tick)
    result = recover(coord,source,worker,audit,tick)
    wire = run.encode(dict(coord,tick_ns=tick,answer=result))
    issued = now()
    row = run.parse(wire)
    received = now()
    predictions.write(run.encode(dict(row,issued_ns=issued,received_ns=received)))
    predictions.flush()
    debit = call('worker',coord)
    allow = [{k:v['phases'][k]==['q0'] for k in ('separate','joint')} for v in row['answer']]
    call('sink',coord,spent=debit['reply']['spent'],allow=allow,
         values=[item['result'][1] for item in audit['reply']['views']],**terms)


def execute(folder,source,worker,sink):
    check(len({c.get_transport().get_remote_server_key().asbytes() for c in (source,worker,sink)})==3)
    folder.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/')+boot
    now = run.local_clock(domain,boot).now_ns
    with ExitStack() as stack:
        peers = {role:Peer(stack,c,role) for role,c in [('source',source),('worker',worker),('sink',sink)]}
        pin = run.parse(peers['worker'].out.readline(512).encode())['truth_sha256']
        code = {n:sha256((HERE/n).read_bytes().replace(b'\r\n',b'\n')).hexdigest() for n in FILES}
        sealed(folder,'public',dict(plan=PLAN,domain=domain,truth_sha256=pin,code=code))
        peers['audit'] = Peer(stack,worker,'audit',peers['worker'])
        print('committed',pin,flush=True)
        with (folder/'calls.jsonl').open('xb') as calls, (folder/'predictions.jsonl').open('xb') as preds:
            def call(role,coord,**extras):
                request = dict(coord,nonce=uuid4().hex,**extras)
                sent = now()
                answer = peers[role].call(request)
                msg = dict(peer=role,request=request,reply=answer,sent_ns=sent,arrived_ns=now())
                check(all(answer[k]==request[k] for k in (*coord,'nonce')))
                calls.write(run.encode(msg))
                return msg

            for n,coord in enumerate(identity(),1):
                process(coord,call,now,preds)
                if n%200==0:
                    print('pairs',n,flush=True)
            for stream in (calls,preds):
                stream.flush()
                os.fsync(stream.fileno())
        pins = {k:run.digest((folder/k).read_bytes()) for k in ('predictions.jsonl','calls.jsonl')}
        sealed(folder,'frozen',dict(pins=pins,frozen_ns=now()))
        print('sealed',flush=True)
        for peer in peers.values():
            peer.archive(folder)
    check(run.digest((folder/'truth.jsonl').read_bytes())==pin)
    sealed(folder,'index',{p.name:run.digest(p.read_bytes()) for p in sorted(folder.iterdir())})
    print('index',run.digest((folder/'index.json').read_bytes()),flush=True)
