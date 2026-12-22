"""Run a controlled two-column dependency trial with three isolated guests."""
from contextlib import ExitStack
import os
from pathlib import Path
import sys
from uuid import uuid4

from . import run
from ..evaluate import require
from ..task_dependency import decide

PLAN = 'f8ac402c2ef1c10f44c1f573a447729a8ecdce53'
POLICIES = ('open','visible','strict','rule')
# The 250 ms evaluation deadline is scored separately from the input lifetime.
TTL = 5_000_000_000


class Peer:
    scripts = ('eve_dependency_peer.py',)

    def __init__(self,stack,client,role,owner=None):
        self.role = role
        if owner is None:
            self.folder = '.lab02-dependency-'+uuid4().hex
            self.sftp = stack.enter_context(client.open_sftp())
            self.sftp.get_channel().settimeout(25)
            self.sftp.mkdir(self.folder,mode=0o700)
            for filename in self.scripts:
                name = self.folder+'/'+filename
                data = Path(__file__).with_name(filename).read_bytes().replace(b'\r\n',b'\n')
                with self.sftp.file(name,'wx') as script:
                    script.write(data)
                with self.sftp.file(name,'rb') as script:
                    require(script.read()==data,'changed guest code')
        else:
            self.folder,self.sftp = owner.folder,owner.sftp
        require(role in ('source','worker','sink','audit'),'unknown peer')
        self.pipe,self.out,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u {self.scripts[-1]} {role}',timeout=25)
        stack.callback(self.pipe.close)

    def call(self,request):
        self.pipe.write(run.encode(request))
        self.pipe.flush()
        line = self.out.readline(2048)
        require(line.endswith('\n'),'incomplete response')
        return run.parse(line.encode())

    def archive(self,folder):
        self.pipe.close()
        require(self.out.read()==b'' and self.err.read()==b'' and self.out.channel.recv_exit_status()==0,
                'incomplete guest')
        names = [self.role]
        if self.role=='worker':
            names.extend(('probe','truth'))
        if self.role=='sink':
            names.append('sink_final')
        for stem in names:
            name = stem+'.jsonl'
            remote = self.folder+'/'+name
            size = self.sftp.stat(remote).st_size
            require(0 < size < 12*1024*1024,'unexpected journal size')
            self.sftp.get(remote,str(folder/name))
            require((folder/name).stat().st_size==size,'short journal')


def schedule():
    for index in range(486):
        session = uuid4().hex
        tasks = [uuid4().hex,uuid4().hex]
        for slot in range(4):
            yield dict(index=index,slot=slot,session=session,task=tasks[slot%2],version=slot//2+1,
                       operation=uuid4().hex)


def estimate(common,source,worker,audit,tick):
    identity = {k:common[k] for k in ('session','task','version','operation')}
    # Independently specified product of the granted fixture row for comparison.
    return decide(identity,source,worker,audit,tick,TTL,(77,21))


def collect(folder,peers,now,*,estimator=estimate,worker_fields=('rows',),policies=POLICIES):
    coordinates = list(schedule())
    calls_file = folder/'calls.jsonl'
    pred_file = folder/'predictions.jsonl'
    with calls_file.open('xb') as calls, pred_file.open('xb') as preds:
        def call(peer,coord,**kwargs):
            request = dict(coord,nonce=uuid4().hex,**kwargs)
            sent = now()
            reply = peers['worker' if peer=='probe' else peer].call(request)
            msg = dict(peer=peer,request=request,reply=reply,sent_ns=sent,arrived_ns=now())
            require(all(reply[k]==v for k,v in request.items()),'crossed reply')
            calls.write(run.encode(msg))
            return msg

        for i, common in enumerate(coordinates):
            source = call('source',common)
            worker = call('worker',common,**{k:source['reply'][k] for k in worker_fields})
            audit = call('audit',common)
            tick = now()
            require(tick>audit['arrived_ns'],'clock resolution')
            result = estimator(common,source,worker,audit,tick)
            wire = run.encode(dict(common,start_ns=source['sent_ns'],tick_ns=tick,**result))
            issued = now()
            parsed = run.parse(wire)
            received = now()
            preds.write(run.encode(dict(parsed,issued_ns=issued,received_ns=received)))
            for policy in policies:
                authorized = parsed['allow'][policy]
                product = {k:worker['reply'][k] if authorized else None for k in ('hit','stored')}
                call('sink',common,policy=policy,**product)
            if (i+1)%324==0:
                print('operations',i+1,flush=True)
        for f in (calls,preds):
            f.flush()
            os.fsync(f.fileno())
        pins = dict(calls=run.digest(calls_file.read_bytes()),predictions=run.digest(pred_file.read_bytes()))
        with (folder/'frozen.json').open('xb') as f:
            f.write(run.encode(dict(pins=pins,frozen_ns=now())))
            f.flush()
            os.fsync(f.fileno())
        print('frozen',pins['predictions'],flush=True)
        for common in coordinates:
            call('probe',common)


def execute(folder,source,worker,sink,*,peer_cls=Peer,plan=PLAN,**collect_args):
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in (source,worker,sink)})==3,
            'guests must differ')
    folder.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/')+boot
    now = run.local_clock(domain,boot).now_ns
    with ExitStack() as stack:
        peers = {role:peer_cls(stack,c,role) for role,c in [('source',source),('worker',worker),('sink',sink)]}
        pin = run.parse(peers['worker'].out.readline(512).encode())['truth_sha256']
        (folder/'public.json').write_bytes(run.encode(dict(plan=plan,domain=domain,truth_sha256=pin)))
        peers['audit'] = peer_cls(stack,worker,'audit',peers['worker'])
        print('committed',pin,flush=True)
        collect(folder,peers,now,**collect_args)
        for peer in peers.values():
            peer.archive(folder)
    require(run.digest((folder/'truth.jsonl').read_bytes())==pin,'changed roles')
    index = {p.name:run.digest(p.read_bytes()) for p in sorted(folder.iterdir())}
    (folder/'index.json').write_bytes(run.encode(index))
    print('index',run.digest((folder/'index.json').read_bytes()),flush=True)
