"""One predeclared synthetic timing pilot over existing SSH channels."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import itertools
import json
from pathlib import Path
import random
import stat
import sys
from threading import Barrier
from time import perf_counter_ns as clock
from uuid import uuid4

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(HERE))
from live332 import expressions
from peer333f import check, digest, encode

ROLES = ('source', 'data', 'service', 'exercise')
DEPLOY = (HERE / 'peer333f.py', LAB / 'phase_prepared_result.py', LAB / 'phase_bound_result.py')
FILES = DEPLOY + tuple(HERE / n for n in ('PLAN333F.md','eve333f.py','score333f.py','live332.py'))
ARCHIVE = [r+'.jsonl' for r in ROLES] + ['timing.jsonl', 'keys.json']


def contents(path):
    return path.read_bytes().replace(b'\r\n', b'\n')


def pins():
    return {f.name: sha256(contents(f)).hexdigest() for f in FILES}


def jobs():
    # The task handle is shared within each pair. The two purposes are absent
    # from both the arithmetic expressions and the metadata sent to the peers.
    order = random.Random(333051)
    work = []
    for doc, form, kind, condition in itertools.product(
            (1, 2), (1, 3), (1, 8, 32), ('active','missing','changed')):
        task = uuid4().int
        p = [[task, 2, doc, 1, 1, 2], 1, *expressions(kind, form)]
        rows = [[10**6+doc*1024+i, 3+(doc+7*i)%37, 5+(3*doc+i)%83] for i in range(16)]
        for purpose in ([1] if kind == 1 else [1, kind]):
            arms = [0, 1, 2]
            order.shuffle(arms)
            work.append(([doc, form, kind, condition, purpose, p, rows], arms))
    order.shuffle(work)
    return work


class Channel:
    def __init__(self, stack, client, role):
        self.role = role
        self.folder = '.lab02-arithmetic-' + uuid4().hex
        s = self.sftp = stack.enter_context(client.open_sftp())
        s.get_channel().settimeout(30)
        s.mkdir(self.folder, mode=0o700)
        check(stat.S_IMODE(s.stat(self.folder).st_mode) == 0o700)
        for f in DEPLOY:
            path = self.folder + '/' + f.name
            raw = contents(f)
            with s.file(path, 'wx') as stream:
                stream.write(raw)
            with s.file(path, 'rb') as stream:
                check(stream.read() == raw)
        command = f'cd {self.folder} && umask 077 && python3 -B -I -u peer333f.py {role}'
        self.pipe, self.out, self.err = client.exec_command(command, timeout=30)
        stack.callback(self.pipe.close)
        self.history = sha256()

    def request(self, action, key, body, expiry=None):
        raw = encode([action, key, body]) + b'\n'
        if expiry is not None:
            check(body[-1] is True)
            expired = encode([action, key, [*body[:-1], False]]) + b'\n'
        before = clock()
        if expiry is not None and before >= expiry:
            raw = expired
        self.pipe.write(raw)
        self.pipe.flush()
        line = self.out.readline(16384)
        if isinstance(line, str):
            line = line.encode('ascii')
        check(line.endswith(b'\n'))
        a, k, reply = json.loads(line)
        check(a == action and k == key)
        self.history.update(line)
        if action == 'run' and self.role == 'service':
            stamp = self.out.readline(16384)
            if isinstance(stamp, str):
                stamp = stamp.encode('ascii')
            check(stamp.endswith(b'\n') and json.loads(stamp)[:2] == ['flushed', key])
            self.history.update(stamp)
        return before, clock(), reply

    def close(self, out):
        self.pipe.close()
        check(not self.out.read() and not self.err.read() and self.out.channel.recv_exit_status() == 0)
        with self.sftp.file(self.folder + '/journal.jsonl','rb') as f:
            raw = f.read()
        check(sha256(raw).digest() == self.history.digest())
        with (out / (self.role + '.jsonl')).open('xb') as f:
            f.write(raw)


def branch(peers, barrier, key, fingerprint, first, second, expiry=None):
    barrier.wait(timeout=30)
    sent, arrived, (binding, payload) = peers[first].request('run', key, [fingerprint, None, None])
    check(binding == fingerprint)
    message = [fingerprint, payload, True if expiry is not None else None]
    forwarded, registered, reply = peers[second].request('run', key, message, expiry)
    check(reply[:2] == [fingerprint, digest(payload)])
    return [sent, arrived, forwarded, registered]


def attempt(peers, pool, key, program, rows, condition, arm, nonce):
    fp = digest(program)
    payload = {'data':rows,'exercise':None}
    if arm:
        prior = {'active':2, 'missing':None, 'changed':1}[condition]
        payload.update(service=None, source=[prior, arm == 2])
    begin = clock()
    prep = {r:pool.submit(peers[r].request,'prepare',key,[program,item,nonce])
            for r,item in payload.items()}
    for role, f in prep.items():
        check(f.result()[2][:2] == [fp, digest(payload[role])])
    if arm:
        a, b = [prep[r].result()[2][2] for r in ('service','exercise')]
        check(a[0] == b[0] and a[1] != b[1])
    ack = deadline = None
    if arm == 2:
        proposal = prep['source'].result()[2][3]
        sent, confirmed, receipt = peers['exercise'].request('offer', key, proposal)
        check(receipt[:2] == [fp, digest(proposal)])
        ack = [prep['source'].result()[1], sent, confirmed]
        deadline = begin + 10**9
    ready = clock()
    start = []
    gate = Barrier(2+bool(arm), action=lambda: start.append(clock()))
    data = pool.submit(branch, peers, gate, key, fp, 'data', 'exercise', deadline)
    forecast = pool.submit(branch, peers, gate, key, fp, 'source', 'service') if arm else None
    gate.wait(timeout=30)
    return [key, begin, ready, start[0], data.result(), forecast.result() if forecast else None, ack]


def save(out, name, obj):
    with (out/name).open('xb') as f:
        f.write(encode(obj)+b'\n')


def collect(clients, out):
    check(set(clients) == {'source','service','exercise'})
    out = Path(out)
    check(out.drive.upper() == 'G:' and out.resolve().drive.upper() == 'G:')
    out.mkdir(exist_ok=True)
    check(not any(out.iterdir()))
    check(clients['service'] is clients['exercise'])
    check(len({c.get_transport().get_remote_server_key().asbytes() for c in clients.values()}) == 2)
    nonce = uuid4().hex
    code = pins()
    schedule = [(meta, [[uuid4().hex, arm] for arm in arms]) for meta, arms in jobs()]
    save(out, 'keys.json', schedule)
    with ExitStack() as stack, ThreadPoolExecutor(4) as pool:
        peers = {r:Channel(stack, clients['source' if r=='data' else r], r) for r in ROLES}
        with (out/'timing.jsonl').open('xb') as f:
            for meta, arms in schedule:
                _, _, _, condition, _, p, rows = meta
                for key, arm in arms:
                    result = attempt(peers, pool, key, p, rows, condition, arm, nonce)
                    f.write(encode(result)+b'\n')
                    f.flush()
        for peer in peers.values():
            peer.close(out)
    check(pins() == code)
    seal = dict(code=code, files={f:sha256((out/f).read_bytes()).hexdigest() for f in ARCHIVE})
    save(out, 'seal333f.json', seal)
    return seal
