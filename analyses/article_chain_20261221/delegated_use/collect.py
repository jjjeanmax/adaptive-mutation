"""One registered EVE-NG session on two isolated guests. Use only synthetic records."""
from contextlib import ExitStack
from os import fsync
from time import perf_counter_ns as now
from uuid import uuid4

from guest import check, digest, encode, json
from observe import HERE, ROLES, decide


def code():
    return {f:digest((HERE/f).read_bytes().replace(b'\r\n',b'\n'))
            for f in ('guest.py','collect.py','observe.py','PLAN.md')}


class Service:
    def __init__(self, stack, client, role, owner=None):
        check(role in ROLES)
        self.role = role
        if owner is None:
            self.channel = stack.enter_context(client.open_sftp())
            self.channel.get_channel().settimeout(25)
            self.folder = '.lab02-grants-'+uuid4().hex
            self.channel.mkdir(self.folder,mode=0o700)
            raw = (HERE/'guest.py').read_bytes().replace(b'\r\n',b'\n')
            path = self.folder+'/guest.py'
            with self.channel.file(path,'wx') as file:
                file.write(raw)
            with self.channel.file(path,'rb') as file:
                check(file.read()==raw)
        else:
            self.channel, self.folder = owner.channel, owner.folder
        self.pipe,self.output,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u guest.py {role}',timeout=30)
        stack.callback(self.pipe.close)
        check(self.output.readline(50)=='ready\n')

    def request(self, op):
        req = dict(op=op,nonce=uuid4().hex)
        start = now()
        self.pipe.write(encode(req))
        self.pipe.flush()
        result = json.loads(self.output.readline(2048))
        return dict(role=self.role,request=req,reply=result,sent=start,received=now())

    def archive(self, target):
        self.pipe.close()
        check(self.output.read()==b'' and self.err.read()==b'' and self.output.channel.recv_exit_status()==0)
        name = self.role+'.jsonl'
        remote = self.folder+'/'+name
        check(0 < self.channel.stat(remote).st_size < 1_000_000)
        self.channel.get(remote,str(target/name))


def execute(authority,executor):
    check(authority.get_transport().get_remote_server_key().asbytes() !=
          executor.get_transport().get_remote_server_key().asbytes())
    out = HERE/'records'
    out.mkdir(exist_ok=False)
    (out/'code.json').write_bytes(encode(code()))
    with ExitStack() as stack:
        first = Service(stack,authority,'authority')
        worker = Service(stack,executor,'executor')
        audit = Service(stack,executor,'audit',worker)
        with (out/'controller.jsonl').open('xb') as log:
            for n in range(120):
                op = uuid4().hex
                records = [s.request(op) for s in (first,worker,audit)]
                tick = now()
                wire = encode(decide(records,tick))
                issued = now()
                received = json.loads(wire)
                delivered = now()
                worker.pipe.write(encode(dict(complete=op)))
                worker.pipe.flush()
                check(worker.output.readline(50)=='done\n')
                log.write(encode(dict(records=records,tick=tick,issued=issued,received=delivered,
                                      answer=received,finished=now())))
                log.flush()
            fsync(log.fileno())
        for s in (first,worker,audit):
            s.archive(out)
    index = {x.name:digest(x.read_bytes()) for x in sorted(out.iterdir())}
    (out/'index.json').write_bytes(encode(index))
    print(digest(encode(index)),flush=True)
