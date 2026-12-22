"""Offline or three isolated guest processes, synthetic operations only."""
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4
import os
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import revision_recovery as frozen
from workflow_phase_review.change_trial import eve_revision as base
from workflow_phase_review.task_revision import Observer, PHASES

PLAN = '1515dabf1146d726e67665d4854469e404eee0ad'
run = base.run
require = base.require


class Peer(base.Peer):
    def __init__(self,stack,client,role,owner=None):
        # The coordinator uploads only the pinned synthetic entry point and its two helpers.
        self.role = role
        if owner is None:
            self.folder = '.lab02-transfer-'+uuid4().hex
            self.sftp = stack.enter_context(client.open_sftp())
            self.sftp.get_channel().settimeout(25)
            self.sftp.mkdir(self.folder,mode=0o700)
            for path in [*(Path(base.__file__).with_name(k) for k in base.Peer.scripts),
                         HERE/'changed_peer.py']:
                remote = self.folder+'/'+path.name
                payload = path.read_bytes().replace(b'\r\n',b'\n')
                with self.sftp.file(remote,'wx') as stream:
                    stream.write(payload)
                with self.sftp.file(remote,'rb') as stream:
                    require(stream.read()==payload,'changed peer source')
        else:
            self.folder,self.sftp = owner.folder,owner.sftp
        require(role in ('source','worker','sink','audit'),'unexpected role')
        self.pipe,self.out,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u changed_peer.py {role}',timeout=25)
        stack.callback(self.pipe.close)


class Extended(frozen.PartialObserver):
    """Fixed and late selection, or one-step lag, may each be ordinary."""
    def update(self,*args):
        row = super().update(*args)
        if row['scope']=='outside':
            g,k,b = self.accepted[-1].triple
            if (k!=g) != (b!=g):
                row['phases'] = ['q0','q3' if k!=g else 'q5']
        return row


class Rules:
    def __init__(self,common):
        self.original = Observer(common)
        self.full = frozen.PartialObserver(common)
        self.missing = frozen.PartialObserver(common)
        self.extended = Extended(common)
        self.drop = Extended(common)

    def update(self,i,s,w,a,tick):
        parameters = (i,s,w,a,tick)
        gap = (i,s,w,None if i==2 else a,tick)
        history = self.original.observe(*parameters)
        full = self.full.update(*parameters)
        missing = self.missing.update(*gap)
        return dict(phases=dict(open=list(PHASES),current=full['phases'],history=history['phases']['history'],
                                cautious=missing['phases']),
                    allow=dict(open=True,current=full['scope']=='current',
                               history=history['allow']['history'],cautious=missing['scope']=='current'),
                    expanded=dict(full=self.extended.update(*parameters)['phases'],
                                  missing=self.drop.update(*gap)['phases']))


def collect(folder,peers,now,schedule=base.transport.schedule):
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
            rules = Rules(common)
            for part in (1,2,3):
                coord = dict(common,part=part)
                source = call('source',coord)
                worker = call('worker',coord,rows=source['reply']['rows'],grant=source['reply']['grant'])
                audit = call('audit',coord)
                tick = now()
                require(tick>audit['arrived_ns'],'clock resolution')
                result = rules.update(part,source,worker,audit,tick)
                wire = run.encode(dict(coord,start_ns=source['sent_ns'],tick_ns=tick,**result))
                issued = now()
                parsed = run.parse(wire)
                received = now()
                predictions.write(run.encode(dict(parsed,issued_ns=issued,received_ns=received)))
            for policy in base.POLICIES:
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
