"""Second pilot. Original driver stays frozen for the first archive."""
from contextlib import ExitStack
from time import perf_counter_ns as now
from uuid import uuid4
import json
import os

import choice
import collect as c
from collect import HERE, PEERS, digest, request, public, sealed
from estimate import estimate, authorize
from guest import encode, check

PLAN = digest((HERE/'contrast/PLAN.md').read_bytes().replace(b'\r\n',b'\n'))
EXTENSIONS = ('run_contrast.py','contrast/allocation.py','contrast/PLAN.md')


def pins():
    return dict(c.pins(), **{s:digest((HERE/s).read_bytes().replace(b'\r\n',b'\n'))
                             for s in EXTENSIONS})


def without_phase(policy, discrepancy, facts, seed):
    if not discrepancy:
        return 'a0'
    if policy=='G_obs':
        return choice.pick('PI_obs',None,facts,seed)
    dep = choice.FACTS[facts][{'G_use':0,'G_new':1}[policy]]
    return {'s':'aS','e':'aE',None:'a0'}[dep]


def select(policy,result,seed,oracle=None):
    if policy not in ('G_obs','G_use','G_new'):
        return c.select(policy,result,seed,oracle)
    check(oracle is None)
    return without_phase(policy,result['valid'] and result['reason']=='outside',
                         result['facts'],seed)


class Peer(c.Peer):
    def __init__(self,stack,client,role):
        check(role in PEERS)
        self.role = role
        self.sftp = stack.enter_context(client.open_sftp())
        self.sftp.get_channel().settimeout(30)
        self.folder = '.lab02-contrast-'+uuid4().hex
        self.sftp.mkdir(self.folder,mode=0o700)
        for f in c.FILES:
            path = self.folder+'/'+f
            source = 'contrast/allocation.py' if f=='design.py' else f
            raw = (HERE/source).read_bytes().replace(b'\r\n',b'\n')
            with self.sftp.file(path,'wx') as channel:
                channel.write(raw)
            with self.sftp.file(path,'rb') as channel:
                check(channel.read()==raw)
        self.pipe,self.out,self.err=client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u guest.py {role}',timeout=30)
        stack.callback(self.pipe.close)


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
