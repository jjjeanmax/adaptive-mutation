"""Only existing authenticated lab accounts. Caller owns SSH configuration and host pins."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from . import run
from ..evaluate import require

ROLES = ('source', 'service', 'exercise')
PEER = Path(__file__).with_name('eve_peer.py')


class Guest:
    """One disposable user-owned fixture directory per peer, never reuse or erase a journal."""

    def __init__(self, stack, client, role, *, reassembly=False):
        require(role in ROLES, 'bad peer role')
        self.folder = '.lab02-receipt-' + uuid4().hex
        self.sftp = stack.enter_context(client.open_sftp())
        self.sftp.get_channel().settimeout(12)
        self.sftp.mkdir(self.folder, mode=0o700)
        path = self.folder + '/eve_peer.py'
        self.outcomes = reassembly and role != 'source'
        program = PEER.with_name('eve_recipient.py') if self.outcomes else PEER
        script = program.read_bytes().replace(b'\r\n', b'\n')
        with self.sftp.file(path, 'wx') as stream:
            stream.write(script)
        with self.sftp.file(path, 'rb') as stream:
            require(stream.read() == script, 'guest installation mismatch')
        command = f'cd {self.folder} && umask 077 && python3 -I -B -u eve_peer.py {role}'
        self.pipe, self.out, self.err = client.exec_command(command, timeout=12)
        stack.callback(self.pipe.close)

    def call(self, record):
        self.pipe.write(run.encode(record))
        self.pipe.flush()
        line = self.out.readline(4096)
        require(line.endswith('\n'), 'peer terminated or oversized response')
        return run.parse(line.encode())

    def archive(self, path):
        self.pipe.close()
        require(self.out.read() == b'' and self.err.read() == b''
                and self.out.channel.recv_exit_status() == 0, 'peer did not complete')
        with self.sftp.file(self.folder + '/journal.jsonl', 'rb') as remote, path.open('xb') as local:
            local.write(remote.read())
        if self.outcomes:
            for kind in ('results', 'closed', 'lookups'):
                target = path.with_name(path.stem + '_' + kind + '.jsonl')
                with self.sftp.file(self.folder + '/' + kind + '.jsonl', 'rb') as remote, target.open('xb') as local:
                    local.write(remote.read())


def deploy(stack: ExitStack, clients, *, reassembly=False):
    """Transport origin comes from three distinct, pre-authenticated client sessions."""
    require(set(clients) == set(ROLES) and len({id(c) for c in clients.values()}) == 3, 'expected three peers')
    keys = [c.get_transport().get_remote_server_key().asbytes() for c in clients.values()]
    require(len(set(keys)) == 3, 'peers share a host key')
    return [{role: Guest(stack, client, role, reassembly=reassembly)
             for role, client in clients.items()} for _ in range(2)]


def archive(folder, peers):
    with ThreadPoolExecutor(2) as pool:
        for role in ROLES:
            jobs = [pool.submit(item[role].archive, folder / f'{role}{i}.jsonl') for i, item in enumerate(peers)]
            for job in jobs:
                job.result()
