"""Run only with the three enrolled, independent guest connections. No discovery."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
from time import perf_counter_ns as now
from uuid import uuid4

import choice
from design import ARMS
from estimate import estimate,select,authorize
from guest import encode,check


HERE = Path(__file__).resolve().parent
PLAN = '96ebf52386c8e12eb7357931f4fd6b0960fa8d49'
FILES = ('design.py','fixture.py','guest.py')
PEERS = ('source','service','recorder')


def digest(data):
    return sha256(data).hexdigest()


def pins():
    paths = [HERE/name for name in (*FILES,'estimate.py','choice.py','admission.py','collect.py',
                                   'PILOT.md','PILOT_LAYOUT.md')]
    paths.extend(choice.LAB/(f+'.py') for f in choice.SOURCES)
    import estimate as est
    paths.extend(est.LAB/'workflow_phase_review'/(f+'.py') for f in ('task_service','task_secondary'))
    return {p.name:digest(p.read_bytes().replace(b'\r\n',b'\n')) for p in paths}


def sealed(folder,name,row):
    with (folder/(name+'.json')).open('xb') as f:
        f.write(encode(row))
        f.flush()
        os.fsync(f.fileno())


class Peer:
    def __init__(self,stack,client,role):
        check(role in PEERS)
        self.role = role
        self.sftp = stack.enter_context(client.open_sftp())
        self.sftp.get_channel().settimeout(30)
        self.folder = '.lab02-outcomes-'+uuid4().hex
        self.sftp.mkdir(self.folder,mode=0o700)
        for f in FILES:
            path = self.folder+'/'+f
            raw = (HERE/f).read_bytes().replace(b'\r\n',b'\n')
            with self.sftp.file(path,'wx') as channel:
                channel.write(raw)
            with self.sftp.file(path,'rb') as channel:
                check(channel.read()==raw)
        self.pipe,self.out,self.err=client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u guest.py {role}',timeout=30)
        stack.callback(self.pipe.close)

    def recv(self):
        line=self.out.readline(8192)
        check(line.endswith('\n'))
        return json.loads(line)

    def call(self,msg):
        self.pipe.write(encode(msg))
        self.pipe.flush()
        return self.recv()

    def archive(self,folder):
        self.pipe.close()
        check(self.out.read()==b'' and self.err.read()==b'' and self.out.channel.recv_exit_status()==0)
        for stem in ([self.role,'truth'] if self.role=='source' else [self.role]):
            name=stem+'.jsonl'
            remote=self.folder+'/'+name
            check(0<self.sftp.stat(remote).st_size<12_000_000)
            self.sftp.get(remote,str(folder/name))


def public(order):
    r = order['reply']
    return dict(order,reply=dict(r,answer={'mandate':r['answer']['mandate']}))


def request(orders,peers,peer,kind,identity=None,**args):
    msg=dict(ticket=uuid4().hex,kind=kind,**args)
    if identity is not None:
        msg['identity']=identity
    sent=now()
    response=peers[peer].call(msg)
    r=dict(sent=sent,arrived=now(),peer=peer,ticket=msg['ticket'],reply=response,inputs=args)
    check(response['kind']==kind and response['ticket']==msg['ticket'] and
          (identity is None or response['identity']==identity))
    orders.write(encode(r))
    return r


def collect(folder,peers):
    names=('calls','forecasts','decisions')
    with ExitStack() as stack:
        calls,pred,dec=[stack.enter_context((folder/(s+'.jsonl')).open('xb')) for s in names]
        for i in range(160):
            order=request(calls,peers,'source','next')
            assignment=order['reply']['answer']
            who=order['reply']['identity']
            arm=assignment['policy']
            first=request(calls,peers,'service','prepare',who,job=assignment['job'])
            # Only the public part of the order and observed service data cross this boundary.
            tick=now()
            answer=estimate(who,public(order),{k:v for k,v in first.items() if k!='inputs'},tick)
            raw=encode(dict(identity=who,tick=tick,answer=answer))
            issued=now()
            frame=json.loads(raw)
            pred.write(encode(dict(frame,issued=issued,received=now())))
            pred.flush()
            os.fsync(pred.fileno())
            oracle=None
            if arm=='oracle':
                oracle=request(calls,peers,'source','oracle',who)['reply']['answer']['q']
            action=select(arm,frame['answer'],assignment['seed'],oracle)
            fresh=request(calls,peers,'service','check',who)
            at=now()
            entry=authorize(action,first,fresh,issued,at,frame['answer']['valid'])
            dec.write(encode(dict(identity=who,arm=arm,action=action,at=at,entry=entry)))
            dec.flush()
            request(calls,peers,'service','apply',who,action=entry['action'],
                    version=first['reply']['answer']['version'])
            for slot in range(1,5):
                step=request(calls,peers,'service','step',who,slot=slot)
                request(calls,peers,'recorder','receipt',who,observed=step['reply']['answer'])
            if (i+1)%32==0:
                print('episodes',i+1,flush=True)
        for f in (calls,pred,dec):
            f.flush()
            os.fsync(f.fileno())
    sealed(folder,'frozen',dict(stamp=now(),pins={s:digest((folder/(s+'.jsonl')).read_bytes()) for s in names}))


def execute(folder,*clients):
    check(len({c.get_transport().get_remote_server_key().asbytes() for c in clients})==3)
    folder.mkdir(exist_ok=False)
    with ExitStack() as stack:
        peers={k:Peer(stack,c,k) for k,c in zip(PEERS,clients,strict=True)}
        pin=peers['source'].recv()['plan']
        sealed(folder,'public',dict(plan=PLAN,pin=pin,code=pins(),domain='QPC/'+uuid4().hex))
        print('committed',pin,flush=True)
        collect(folder,peers)
        for peer in peers.values():
            peer.archive(folder)
    check(digest((folder/'truth.jsonl').read_bytes())==pin)
    sealed(folder,'index',{p.name:digest(p.read_bytes()) for p in sorted(folder.iterdir())})
    print('index',digest((folder/'index.json').read_bytes()),flush=True)
