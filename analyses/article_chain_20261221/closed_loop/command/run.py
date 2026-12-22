"""Only registered guest connections supplied by the existing local deployment."""
from contextlib import ExitStack
import json
import os
from time import perf_counter_ns as now
from uuid import uuid4

import collect as c
from collect import digest, sealed, request, PEERS, check, encode
from command.design_cmd import N, origin_view
from command.observer import estimate

BASE = c.HERE / 'command'
FILES = ('node.py', 'effects.py', 'executor.py', 'design_cmd.py')
PLAN = digest((BASE/'PLAN.md').read_bytes().replace(b'\r\n',b'\n'))


def pins():
    paths = [BASE/n for n in (*FILES, 'observer.py', 'run.py', 'PLAN.md')]
    return dict(c.pins(), **{'command/'+p.name:digest(p.read_bytes().replace(b'\r\n',b'\n'))
                            for p in paths})


class Peer(c.Peer):
    def __init__(self, stack, client, role):
        check(role in PEERS)
        self.role = role
        self.sftp = stack.enter_context(client.open_sftp())
        self.sftp.get_channel().settimeout(45)
        self.folder = '.lab02-provenance-'+uuid4().hex
        self.sftp.mkdir(self.folder, mode=0o700)
        for f in (*FILES, 'fixture.py'):
            path = self.folder+'/'+f
            src = c.HERE/f if f == 'fixture.py' else BASE/f
            raw = src.read_bytes().replace(b'\r\n',b'\n')
            with self.sftp.file(path,'wx') as channel:
                channel.write(raw)
            with self.sftp.file(path,'rb') as channel:
                check(channel.read() == raw)
        self.pipe,self.out,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u node.py {role}', timeout=45)
        stack.callback(self.pipe.close)

    def archive(self, folder):
        self.pipe.close()
        check(self.out.read() == b'' and self.err.read() == b'' and self.out.channel.recv_exit_status() == 0)
        journal = self.role+'.jsonl'
        self.sftp.get(self.folder+'/'+journal, str(folder/journal))
        if self.role in ('source', 'recorder'):
            self.sftp.get(self.folder+'/commitment.jsonl',str(folder/(self.role+'_plan.jsonl')))
        if self.role != 'source':
            name = 'execution.sqlite' if self.role == 'service' else 'effects.sqlite'
            self.sftp.get(self.folder+'/'+name,str(folder/name))


def window(prefix):
    stamps = [dict(peer=x['peer'], sent=x['sent'], arrived=x['arrived'], ticket=x['ticket'],
                   echo=x['reply']['ticket'], kind=x['reply']['kind'], identity=x['reply']['identity'])
              for x in prefix]
    records = [x['reply']['answer'] for x in prefix]
    return stamps, origin_view(*records)


def collect(folder, peers):
    with (folder/'calls.jsonl').open('xb') as calls, (folder/'issued.jsonl').open('xb') as pred:
        for i in range(N):
            order = request(calls, peers, 'source','order')
            grant = order['reply']['answer']
            who = order['reply']['identity']
            check(who == grant['identity'])
            launch = request(calls, peers, 'recorder','launch', who, grant=grant)
            first = request(calls, peers, 'service','start', who, job=launch['reply']['answer']['job'])
            reserve = request(calls, peers, 'recorder','reserve', who)
            stamps, facts = window((order, launch, first, reserve))
            tick = now()
            answer = estimate(who, stamps, tick, facts)
            raw = encode(dict(identity=who, tick=tick, answer=answer))
            issued = now()
            frame = json.loads(raw)
            pred.write(encode(dict(frame, issued=issued)))
            pred.flush()
            os.fsync(pred.fileno())
            ack = request(calls, peers, 'recorder','accept', who, frame=frame)
            check(ack['reply']['answer']['sha'] == digest(raw))
            result = digest(encode(first['reply']['answer']['service']))
            request(calls, peers, 'recorder','deliver', who, digest=result)
            request(calls, peers, 'service','finish', who)
            if (i+1) % 400 == 0:
                print('operations', i+1, flush=True)
        for f in (calls,pred):
            f.flush()
            os.fsync(f.fileno())
    sealed(folder,'frozen',dict(stamp=now(), pins={k:digest((folder/k).read_bytes())
                                                 for k in ('calls.jsonl','issued.jsonl')}))


def execute(folder, *clients):
    check(len({c.get_transport().get_remote_server_key().asbytes() for c in clients}) == 3)
    folder.mkdir(exist_ok=False)
    with ExitStack() as stack:
        peers = {k:Peer(stack,c,k) for k,c in zip(PEERS,clients,strict=True)}
        plans = {k:peers[k].recv()['plan'] for k in ('source','recorder')}
        sealed(folder,'public',dict(plan=PLAN, assignments=plans, code=pins(),domain='QPC/'+uuid4().hex))
        print('committed', plans, flush=True)
        collect(folder,peers)
        for peer in peers.values():
            peer.archive(folder)
    for k,pin in plans.items():
        check(digest((folder/(k+'_plan.jsonl')).read_bytes()) == pin)
    sealed(folder,'index',{p.name:digest(p.read_bytes()) for p in sorted(folder.iterdir())})
    print('index',digest((folder/'index.json').read_bytes()),flush=True)
