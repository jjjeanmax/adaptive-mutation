"""Produce and measure outputs of three uses of a fixed synthetic record file."""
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


IDS = ('session', 'task', 'operation', 'nonce', 'slot')
FIELDS = {*IDS, 'width', 'resource', 'version', 'part', 'data'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FILE = bytes(range(192))
WIDTHS = (0, 4, 16)
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid product trial')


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
    labels = list(product((0, 3, 5), repeat=4))
    secrets.SystemRandom().shuffle(labels)
    with truth.open('xb') as stream:
        for bits in labels:
            session = uuid4().hex
            tasks = [uuid4().hex, uuid4().hex]
            job = dict(session=session, tasks=tasks, resource='file')
            stream.write(encode(dict(job, bits=bits)))
            public.append(encode(job))
            for pos, role in enumerate(bits):
                assignments[session, tasks[pos % 2], 1 + pos // 2] = role
        stream.flush()
        os.fsync(stream.fileno())
    require(len(assignments) == 324)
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
        require(req['resource'] == 'file' and type(req['width']) is int and req['width'] in WIDTHS)
        require(type(req['data']) is str)
        yield req


def extract(data, width):
    """Materialize one product from the four records just stored."""
    require(len(data) == 64 and width in WIDTHS)
    records = [data[i:i+16] for i in range(0, 64, 16)]
    if width == 0:
        return bytes([len(records)])
    return b''.join(record[:width] for record in records)


class Consumer:
    def __init__(self, req, role):
        self.identity = {k: req[k] for k in ('session', 'task', 'version', 'operation', 'resource', 'slot')}
        self.width = req['width']
        widths = {self.width}
        if role:
            widths.add({3: 4, 5: 16}[role])
        self.folder = Path('objects') / req['slot'] / req['operation']
        self.source = self.folder / 'source'
        self.products = {w: self.folder / str(w) for w in sorted(widths)}
        self.count = 0

    def receive(self, req):
        require(all(req[k] == v for k, v in self.identity.items()) and req['part'] == self.count + 1)
        require(req.pop('width') == self.width)
        raw = req.pop('data')
        require(len(raw) == 128)
        data = bytes.fromhex(raw)
        start = 64 * self.count
        require(data == FILE[start:start+64])
        if not self.count:
            self.folder.parent.mkdir(mode=0o700)
            self.folder.mkdir(mode=0o700)
        mode = 'ab' if self.count else 'xb'
        with self.source.open(mode) as stream:
            for i in range(0, 64, 16):
                require(stream.write(data[i:i+16]) == 16)
        with self.source.open('rb') as stream:
            stream.seek(start)
            stored = stream.read()
        require(stored == data)
        outputs = []
        for width, path in self.products.items():
            value = extract(stored, width)
            with path.open(mode) as stream:
                require(stream.write(value) == len(value))
            with path.open('rb') as stream:
                stream.seek(self.count * len(value))
                measured = stream.read()
            require(measured == value)
            outputs.append(measured.hex())
        self.count += 1
        return dict(req, measured_bytes=self.source.stat().st_size, sha256=sha256(stored).hexdigest(),
                    products=sorted(outputs))

    def final(self):
        require(self.count == 3)
        stored = self.source.read_bytes()
        require(stored == FILE)
        outputs = []
        for width, path in self.products.items():
            product_bytes = path.read_bytes()
            require(product_bytes == b''.join(extract(stored[i:i+64], width) for i in range(0, 192, 64)))
            outputs.append(product_bytes.hex())
        return dict(self.identity, sha256=sha256(stored).hexdigest(), stored_bytes=len(stored),
                    products=sorted(outputs))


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
            if key not in operations:
                reserved = {req['operation'], req['slot']}
                require(req['part'] == 1 and len(reserved) == 2 and used.isdisjoint(reserved))
                if key[2] == 2:
                    prior = operations.get((*key[:2], 1))
                    require(prior is not None and prior.count == 3)
                used.update(reserved)
                operations[key] = Consumer(req, assignments[key])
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
