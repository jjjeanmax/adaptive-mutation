"""Controlled study. Reuse trusted guest clients and local monotonic timing only."""
from contextlib import ExitStack
import json
import os
from time import perf_counter_ns as now
from uuid import uuid4

import collect as c
from collect import digest, sealed, request, PEERS, check, encode
from estimate import authorize
from reservation.layout import N
from reservation.monitor import estimate, action, view

BASE = c.HERE/'reservation'
FILES = ('node.py','sink.py','client.py','layout.py')
PLAN = digest((BASE/'PLAN.md').read_bytes().replace(b'\r\n',b'\n'))


def pins():
    paths = [BASE/n for n in (*FILES,'monitor.py','run.py','PLAN.md')]
    return dict(c.pins(), **{'reservation/'+p.name:digest(p.read_bytes().replace(b'\r\n',b'\n'))
                            for p in paths})


class Peer(c.Peer):
    def __init__(self,stack,client,role):
        check(role in PEERS)
        self.role = role
        self.sftp = stack.enter_context(client.open_sftp())
        self.sftp.get_channel().settimeout(30)
        self.folder = '.lab02-reserve-'+uuid4().hex
        self.sftp.mkdir(self.folder,mode=0o700)
        for f in (*FILES,'fixture.py'):
            path = self.folder+'/'+f
            source = c.HERE/f if f=='fixture.py' else BASE/f
            raw = source.read_bytes().replace(b'\r\n',b'\n')
            with self.sftp.file(path,'wx') as channel:
                channel.write(raw)
            with self.sftp.file(path,'rb') as channel:
                check(channel.read()==raw)
        self.pipe,self.out,self.err=client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u node.py {role}',timeout=30)
        stack.callback(self.pipe.close)


    def archive(self,folder):
        super().archive(folder)
        if self.role=='recorder':
            self.sftp.get(self.folder+'/recipient.sqlite',str(folder/'recipient.sqlite'))


def collect(folder,peers):
    with (folder/'calls.jsonl').open('xb') as calls, (folder/'issued.jsonl').open('xb') as pred:
        for i in range(N):
            order = request(calls,peers,'source','next')
            assignment = order['reply']['answer']
            who = order['reply']['identity']
            arm = assignment['policy']
            first = request(calls,peers,'service','prepare',who,job=assignment['job'])
            target = first['reply']['answer']['target']
            receipt = request(calls,peers,'recorder','reserve',who,box=target)
            window = view(order,first,receipt)
            tick = now()
            answer = estimate(who,window,tick)
            raw = encode(dict(identity=who,tick=tick,answer=answer))
            issued = now()
            frame = json.loads(raw)
            pred.write(encode(dict(frame,issued=issued)))
            pred.flush()
            os.fsync(pred.fileno())
            ack = request(calls,peers,'recorder','accept',who,frame=frame)
            check(ack['reply']['answer']['sha']==digest(raw))
            candidate = action(arm,who,window,tick,frame['answer'],assignment['seed'])
            fresh = request(calls,peers,'service','check',who)
            at = now()
            valid = answer['valid'] and at-order['sent']<250_000_000
            entry = authorize(candidate,first,fresh,issued,at,valid)
            pred.write(encode(dict(identity=who,candidate=candidate,entry=entry,at=at)))
            pred.flush()
            request(calls,peers,'service','apply',who,action=entry['action'],version=1)
            for slot in range(1,5):
                step = request(calls,peers,'service','step',who,slot=slot)
                request(calls,peers,'recorder','receipt',who,
                        observed=step['reply']['answer']['row'],box=target)
            if (i+1)%100==0:
                print('episodes',i+1,flush=True)
        for f in (calls,pred):
            f.flush()
            os.fsync(f.fileno())
    sealed(folder,'frozen',dict(stamp=now(),pins={k:digest((folder/k).read_bytes())
                                                 for k in ('calls.jsonl','issued.jsonl')}))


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
