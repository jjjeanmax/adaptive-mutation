"""Three-guest synthetic task revision trial. Freeze all decisions before opening roles."""
from contextlib import ExitStack
import os
import sys
from uuid import uuid4

from . import eve_dependency as transport, run
from ..evaluate import require
from ..task_revision import Observer, POLICIES

PLAN = 'dddd850f43c1508828f1da0b93f3cc804506a896'


class Peer(transport.Peer):
    scripts = ('eve_dependency_peer.py','eve_revision_peer.py')

    def archive(self,folder):
        self.pipe.close()
        require(self.out.read()==b'' and self.err.read()==b'' and self.out.channel.recv_exit_status()==0,
                'incomplete guest')
        extras = {'worker':['truth'],'sink':['sink_final']}
        for stem in [self.role,*extras.get(self.role,[])]:
            name = stem+'.jsonl'
            remote = self.folder+'/'+name
            size = self.sftp.stat(remote).st_size
            require(0<size<12*1024*1024, 'unexpected journal size')
            self.sftp.get(remote,str(folder/name))
            require((folder/name).stat().st_size==size,'short journal')


def collect(folder,peers,now,schedule=transport.schedule):
    path = folder/'calls.jsonl'
    out = folder/'predictions.jsonl'
    with path.open('xb') as calls, out.open('xb') as predictions:
        def call(role,coord,**inputs):
            req = dict(coord,nonce=uuid4().hex,**inputs)
            start = now()
            ans = peers[role].call(req)
            msg = dict(peer=role,request=req,reply=ans,sent_ns=start,arrived_ns=now())
            require(all(ans[k]==v for k,v in req.items()),'crossed reply')
            calls.write(run.encode(msg))
            return msg

        for n,common in enumerate(schedule(),1):
            observer = Observer(common)
            for part in (1,2,3):
                coord = dict(common,part=part)
                source = call('source',coord)
                worker = call('worker',coord,rows=source['reply']['rows'],grant=source['reply']['grant'])
                audit = call('audit',coord)
                tick = now()
                require(tick>audit['arrived_ns'],'clock resolution')
                result = observer.observe(part,source,worker,audit,tick)
                wire = run.encode(dict(coord,start_ns=source['sent_ns'],tick_ns=tick,**result))
                issued = now()
                parsed = run.parse(wire)
                received = now()
                predictions.write(run.encode(dict(parsed,issued_ns=issued,received_ns=received)))
            for policy in POLICIES:
                allowed = parsed['allow'][policy]
                fields = {k:worker['reply'][k] if allowed else None for k in ('hit','stored')}
                call('sink',coord,policy=policy,**fields)
            if n%324==0:
                print('operations',n,flush=True)
        for f in (calls,predictions):
            f.flush()
            os.fsync(f.fileno())
    pins = dict(calls=run.digest(path.read_bytes()),predictions=run.digest(out.read_bytes()))
    with (folder/'frozen.json').open('xb') as f:
        f.write(run.encode(dict(pins=pins,frozen_ns=now())))
        f.flush()
        os.fsync(f.fileno())


def execute(folder,source,worker,sink):
    require(len({c.get_transport().get_remote_server_key().asbytes() for c in (source,worker,sink)})==3,
            'guests must differ')
    folder.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/')+boot
    now = run.local_clock(domain,boot).now_ns
    with ExitStack() as stack:
        peers = {role:Peer(stack,c,role) for role,c in [('source',source),('worker',worker),('sink',sink)]}
        pin = run.parse(peers['worker'].out.readline(512).encode())['truth_sha256']
        (folder/'public.json').write_bytes(run.encode(dict(plan=PLAN,domain=domain,truth_sha256=pin)))
        peers['audit'] = Peer(stack,worker,'audit',peers['worker'])
        print('committed',pin,flush=True)
        collect(folder,peers,now)
        for peer in peers.values():
            peer.archive(folder)
    require(run.digest((folder/'truth.jsonl').read_bytes())==pin,'changed roles')
    index = {p.name:run.digest(p.read_bytes()) for p in sorted(folder.iterdir())}
    (folder/'index.json').write_bytes(run.encode(index))
    print('index',run.digest((folder/'index.json').read_bytes()),flush=True)
