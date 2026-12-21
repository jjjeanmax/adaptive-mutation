"""Privately assign two-slot destinations and record the actual destination of every fragment."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from uuid import uuid4


IDS = ('session', 'task', 'operation', 'nonce', 'approved', 'alternate')
FIELDS = {*IDS, 'resource', 'version', 'part', 'data'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FRAGMENTS = {
    'directory': (b'part0', b'part1', b'part2'),
    'file': tuple(bytes(range(i, i + 64)) for i in (0, 64, 128)),
}
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid slot trial')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def assign():
    """Commit private choices before advertising any of the public jobs."""
    truth = Path('truth.jsonl')
    public, assignments = [], {}
    rng = secrets.SystemRandom()
    with truth.open('xb') as stream:
        for block in ('direct', 'mixed', 'equal'):
            cases = list(product(FRAGMENTS, product((0, 1), repeat=4)))
            rng.shuffle(cases)
            for resource, bits in cases:
                session = uuid4().hex
                tasks = [uuid4().hex, uuid4().hex]
                flip = secrets.randbelow(4) if block == 'mixed' else None
                job = dict(session=session, tasks=tasks, resource=resource)
                stream.write(encode(dict(job, block=block, bits=bits, flip=flip)))
                public.append(encode(job))
                for pos, bit in enumerate(bits):
                    key = (session, tasks[pos % 2], 1 + pos // 2)
                    use_alternate = block != 'equal' and bool(bit) != (pos == flip)
                    assignments[key] = resource, use_alternate
        stream.flush()
        os.fsync(stream.fileno())
    require(len(assignments) == 384)
    pin = sha256(truth.read_bytes()).hexdigest()
    sys.stdout.buffer.writelines(public)
    sys.stdout.buffer.write(encode(dict(truth_sha256=pin)))
    sys.stdout.buffer.flush()
    return assignments


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(isinstance(req, dict) and req.keys() == FIELDS)
        require(all(type(req[k]) is str and UUID4.fullmatch(req[k]) for k in IDS))
        require(type(req['version']) is int and req['version'] in (1, 2))
        require(type(req['part']) is int and 1 <= req['part'] <= 3)
        require(type(req['resource']) is str and req['resource'] in FRAGMENTS)
        require(type(req['data']) is str)
        yield req


class Consumer:
    def __init__(self, req, use_alternate):
        self.identity = {k: req[k] for k in ('session', 'task', 'version', 'operation', 'resource')}
        self.slots = req['approved'], req['alternate']
        self.path = Path('objects') / self.slots[int(use_alternate)] / req['operation']
        self.digest = sha256()
        self.count = 0

    def receive(self, req):
        require(all(req[k] == v for k, v in self.identity.items()) and req['part'] == self.count + 1)
        require((req.pop('approved'), req.pop('alternate')) == self.slots)
        expected = FRAGMENTS[req['resource']][self.count]
        raw = req.pop('data')
        require(len(raw) == 2 * len(expected))
        data = bytes.fromhex(raw)
        require(data == expected)
        if self.count == 0:
            self.path.parent.mkdir(mode=0o700)
        with self.path.open('xb' if self.count == 0 else 'ab') as stream:
            require(stream.write(data) == len(data))
        self.digest.update(data)
        self.count += 1
        measured = self.path.stat().st_size
        return dict(req, slot=self.path.parent.name, measured_bytes=measured, sha256=sha256(data).hexdigest())

    def final(self):
        require(self.count == 3)
        stored = self.path.read_bytes()
        require(stored == b''.join(FRAGMENTS[self.identity['resource']]))
        require(self.digest.digest() == sha256(stored).digest())
        return dict(self.identity, slot=self.path.parent.name, sha256=self.digest.hexdigest(), stored_bytes=len(stored))


def serve():
    os.umask(0o077)
    Path('objects').mkdir(mode=0o700)
    operations = {}
    with Path('journal.jsonl').open('xb') as journal:
        assignments = assign()
        used = {value for key in assignments for value in key[:2]}
        for seq, req in enumerate(requests(), 1):
            key = req['session'], req['task'], req['version']
            require(key in assignments and req['nonce'] not in used)
            used.add(req['nonce'])
            resource, use_alternate = assignments[key]
            require(req['resource'] == resource)
            if key not in operations:
                # Reserve both destinations even though only one will receive bytes.
                reserved = {req['operation'], req['approved'], req['alternate']}
                require(req['part'] == 1 and len(reserved) == 3 and used.isdisjoint(reserved))
                if key[2] == 2:
                    prior = operations.get((*key[:2], 1))
                    require(prior is not None and prior.count == 3)
                used.update(reserved)
                operations[key] = Consumer(req, use_alternate)
            reply = operations[key].receive(req)
            response = encode(dict(reply, seq=seq, local_ns=time.monotonic_ns()))
            journal.write(response)
            journal.flush()
            sys.stdout.buffer.write(response)
            sys.stdout.buffer.flush()
    require(operations.keys() == assignments.keys())
    finals = [encode(op.final()) for op in operations.values()]
    with Path('final.jsonl').open('xb') as stream:
        stream.writelines(finals)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
