"""Controller using three already registered EVE-NG guests. No access to the private plan."""
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import sys
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'experiments'/'article2-attack-state-lab-v02'))
from workflow_phase_review.change_trial.eve_revision import Peer as Transport, run

if __package__:
    from .observer import check,accepts
    from .paired import estimate
else:
    from paired import estimate
    from observer import check,accepts

PLAN = 'fd37ceef5107fe3e6e891042b8432b510aa7f9b1'


class Peer(Transport):
    def __init__(self,stack,client,role,owner=None):
        self.role = role
        if owner is None:
            self.folder = '.lab02-choice-replica-'+uuid4().hex
            self.sftp = stack.enter_context(client.open_sftp())
            self.sftp.get_channel().settimeout(25)
            self.sftp.mkdir(self.folder,mode=0o700)
            for filename in ('guest.py','paired_guest.py'):
                name = self.folder+'/'+filename
                data = (HERE/filename).read_bytes().replace(b'\r\n',b'\n')
                with self.sftp.file(name,'wx') as script:
                    script.write(data)
                with self.sftp.file(name,'rb') as script:
                    check(script.read()==data)
        else:
            self.folder,self.sftp = owner.folder,owner.sftp
        check(role in ('source','worker','sink','audit'))
        self.pipe,self.out,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u paired_guest.py {role}',timeout=30)
        stack.callback(self.pipe.close)


def identity():
    for _ in range(600):
        session = uuid4().hex
        tasks = [uuid4().hex for _ in range(2)]
        for version in (1,2):
            yield dict(session=session,tasks=tasks,version=version,ops=[uuid4().hex for _ in range(2)])


def sealed(folder,stem,record):
    with (folder/(stem+'.json')).open('xb') as file:
        file.write(run.encode(record))
        file.flush()
        os.fsync(file.fileno())


def collect(folder,peers,now):
    with (folder/'calls.jsonl').open('xb') as calls, (folder/'predictions.jsonl').open('xb') as predictions:
        def call(peer,coord,**inputs):
            req = dict(coord,nonce=uuid4().hex,**inputs)
            start = now()
            ans = peers[peer].call(req)
            msg = dict(peer=peer,request=req,reply=ans,sent_ns=start,arrived_ns=now())
            check(all(ans[k]==req[k] for k in (*coord,'nonce')))
            calls.write(run.encode(msg))
            return msg

        for n,coord in enumerate(identity(),1):
            order = call('source',coord)
            terms = {k:order['reply'][k] for k in ('expected',)}
            use = call('worker',coord,**terms)
            read = call('audit',coord)
            tick = now()
            check(tick>read['arrived_ns'])
            answer = estimate(coord,order,use,read,tick)
            wire = run.encode(dict(coord,tick_ns=tick,answer=answer))
            issued = now()
            received = run.parse(wire)
            row = dict(received,issued_ns=issued,received_ns=now())
            predictions.write(run.encode(row))
            predictions.flush()
            os.fsync(predictions.fileno())
            ranks = call('source',coord)['reply']['ranks']
            allow = [accepts(v,r) for v,r in zip(received['answer'],ranks,strict=True)]
            final = call('worker',coord,ranks=ranks)
            call('sink',coord,selected=final['reply']['selected'],allow=allow,**terms)
            if n%200==0:
                print('pairs',n,flush=True)
        for f in (calls,predictions):
            f.flush()
            os.fsync(f.fileno())
    sealed(folder,'frozen',dict(pins={f.name:run.digest(f.read_bytes()) for f in
           (folder/'calls.jsonl',folder/'predictions.jsonl')},frozen_ns=now()))


def execute(folder,source,worker,sink):
    check(len({c.get_transport().get_remote_server_key().asbytes() for c in (source,worker,sink)})==3)
    folder.mkdir(exist_ok=False)
    boot = uuid4().hex
    domain = ('QPC/' if sys.platform=='win32' else 'CLOCK_MONOTONIC/')+boot
    now = run.local_clock(domain,boot).now_ns
    with ExitStack() as stack:
        peers = {role:Peer(stack,c,role) for role,c in [('source',source),('worker',worker),('sink',sink)]}
        pin = run.parse(peers['worker'].out.readline(512).encode())['truth_sha256']
        code = {name:sha256((HERE/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                for name in ('guest.py','observer.py','paired.py','paired_guest.py','replica.py')}
        sealed(folder,'public',dict(plan=PLAN,domain=domain,truth_sha256=pin,code=code))
        peers['audit'] = Peer(stack,worker,'audit',peers['worker'])
        print('committed',pin,flush=True)
        collect(folder,peers,now)
        print('sealed',flush=True)
        for peer in peers.values():
            peer.archive(folder)
    check(run.digest((folder/'truth.jsonl').read_bytes())==pin)
    sealed(folder,'index',{p.name:run.digest(p.read_bytes()) for p in sorted(folder.iterdir())})
    print('index',run.digest((folder/'index.json').read_bytes()),flush=True)
