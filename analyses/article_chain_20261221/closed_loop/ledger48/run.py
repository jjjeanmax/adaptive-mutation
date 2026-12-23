"""Laboratory only. No external service. Enrolled SSH transports supplied by operator."""
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from reservation import run as old
from reservation.sink import check
from contrast26.run import isolated, pins as earlier
from ledger48 import layout, observer

BASE = Path(__file__).resolve().parent
PLAN = old.digest((BASE/'PLAN.md').read_bytes().replace(b'\r\n', b'\n'))
FILES = (*old.FILES, 'stock.py')


def pins():
    paths = ['node.py','layout.py','stock.py','observer.py','run.py','PLAN.md']
    return dict(earlier(), **{'ledger48/'+p:old.digest(
        (BASE/p).read_bytes().replace(b'\r\n', b'\n')) for p in paths})


class _GuestFiles:
    def __truediv__(self, filename):
        check(filename in FILES)
        return (old.BASE if filename in ('client.py','sink.py') else BASE) / filename


class Peer(old.Peer):
    __init__ = isolated(old.Peer.__init__, BASE=_GuestFiles(), FILES=FILES)


collect = isolated(old.collect, N=layout.N, estimate=observer.estimate, view=observer.view,
                   action=observer.action)


def execute(folder, *clients):
    check(len(clients)==3 and len({
        c.get_transport().get_remote_server_key().asbytes() for c in clients})==3)
    folder = Path(folder)
    folder.mkdir(exist_ok=False)
    with ExitStack() as stack:
        peers = {role: Peer(stack, client, role)
                 for role,client in zip(old.PEERS,clients,strict=True) if role!='source'}
        recipient = peers['recorder']
        inventory = recipient.recv()
        for src, name, key in [('allocation.json','allocation.json','stock'),
                               ('recipient.sqlite','initial.sqlite','snapshot')]:
            remote = recipient.folder+'/'+src
            check(0 < recipient.sftp.stat(remote).st_size < 8_000_000)
            recipient.sftp.get(remote,str(folder/name))
            check(old.digest((folder/name).read_bytes()) == inventory[key])
        # Prepare allocator before starting its process so the measured service
        # and recipient never have access to the labels or the selected policy.
        peers['source'] = source = Source(stack, clients[0], folder/'allocation.json')
        pin = source.recv()['plan']
        old.sealed(folder,'public',dict(plan=PLAN,pin=pin,code=pins(),domain='QPC/'+uuid4().hex,
                                         inventory=inventory))
        print('committed',pin,flush=True)
        collect(folder,peers)
        for peer in peers.values():
            peer.archive(folder)
    check(old.digest((folder/'truth.jsonl').read_bytes())==pin)
    old.sealed(folder,'index',{p.name:old.digest(p.read_bytes()) for p in sorted(folder.iterdir())})
    print('index',old.digest((folder/'index.json').read_bytes()),flush=True)


class Source(Peer):
    def __init__(self, stack, client, allocation):
        self.role = 'source'
        self.sftp = stack.enter_context(client.open_sftp())
        self.sftp.get_channel().settimeout(30)
        self.folder = '.lab02-stock-'+uuid4().hex
        self.sftp.mkdir(self.folder, mode=0o700)
        for name in (*FILES, 'fixture.py', 'allocation.json'):
            path = allocation if name=='allocation.json' else (
                old.c.HERE/name if name=='fixture.py' else _GuestFiles()/name)
            raw = path.read_bytes().replace(b'\r\n',b'\n')
            remote = self.folder+'/'+name
            with self.sftp.file(remote,'wx') as channel:
                channel.write(raw)
            with self.sftp.file(remote,'rb') as channel:
                check(channel.read() == raw)
        self.pipe,self.out,self.err = client.exec_command(
            f'cd {self.folder} && umask 077 && python3 -I -B -u node.py source', timeout=30)
        stack.callback(self.pipe.close)
