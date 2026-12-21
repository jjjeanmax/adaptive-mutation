"""Passive fixture sink for projected records, verified from files at receipt and close."""
import json
import os
from pathlib import Path
import re
import sys
import time


IDENTITY = ('session', 'task', 'version', 'operation', 'resource', 'slot')
FIELDS = {*IDENTITY, 'part', 'nonce', 'products'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid fixture delivery')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def identifier(value):
    return type(value) is str and UUID4.fullmatch(value)


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(isinstance(req, dict) and req.keys() == FIELDS)
        require(all(identifier(req[k]) for k in ('session', 'task', 'operation', 'slot', 'nonce')))
        require(type(req['version']) is int and req['version'] in (1, 2) and req['resource'] == 'file')
        require(type(req['part']) is int and 1 <= req['part'] <= 3)
        products = req['products']
        require(type(products) is list and len(products) <= 2 and (products or req['part'] == 3))
        yield req


def fragment(part, width):
    start = 64 * (part - 1)
    return b''.join(bytes(range(i, i + width)) for i in range(start, start + 64, 16))


def parse_products(req):
    widths = {}
    for pair in req['products']:
        require(type(pair) is list and len(pair) == 2)
        recipient, data = pair
        require(identifier(recipient) and recipient not in widths and type(data) is str)
        require(len(data) in (32, 128))
        width = len(data) // 8
        require(data == fragment(req['part'], width).hex())
        widths[recipient] = width
    return widths


class Operation:
    def __init__(self, req, widths):
        self.identity = {k: req[k] for k in IDENTITY}
        self.widths = widths
        self.count = 0
        self.folder = Path('objects') / req['slot'] / req['operation']
        self.folder.parent.mkdir(mode=0o700)
        self.folder.mkdir(mode=0o700)
        self.parts = {recipient: [] for recipient in widths}

    def read(self, recipient):
        data = (self.folder / recipient).read_bytes()
        require(data == b''.join(fragment(p, width) for p, width in self.parts[recipient]))
        return data

    def receive(self, req, widths):
        require(all(req[k] == v for k, v in self.identity.items()) and req['part'] == self.count + 1)
        # A late routing or projection change is observable only on the last delivery.
        if req['part'] != 3:
            require(widths == self.widths)
        received = []
        for recipient, raw in req['products']:
            data = bytes.fromhex(raw)
            history = self.parts.setdefault(recipient, [])
            with (self.folder / recipient).open('ab' if history else 'xb') as f:
                require(f.write(data) == len(data))
            history.append((req['part'], widths[recipient]))
            stored = self.read(recipient)
            received.append([recipient, stored[-len(data):].hex()])
        self.count += 1
        return dict(req, products=received)

    def final(self):
        require(self.count == 3)
        require({p.name for p in self.folder.iterdir()} == self.parts.keys())
        return dict(self.identity, products=[[r, self.read(r).hex()] for r in sorted(self.parts)])


def serve():
    os.umask(0o077)
    Path('objects').mkdir(mode=0o700)
    tasks, used = {}, set()
    with Path('journal.jsonl').open('xb') as journal:
        for seq, req in enumerate(requests(), 1):
            key = req['session'], req['task'], req['version']
            widths = parse_products(req)
            require(req['nonce'] not in used)
            used.add(req['nonce'])
            if key not in tasks:
                reserved = {req['operation'], req['slot']}
                require(req['part'] == 1 and len(reserved) == 2 and used.isdisjoint(reserved))
                used.update(reserved)
                tasks[key] = Operation(req, widths)
            row = tasks[key].receive(req, widths)
            wire = encode(dict(row, seq=seq, local_ns=time.monotonic_ns()))
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
    require(tasks)
    outcomes = [encode(task.final()) for task in tasks.values()]
    with Path('final.jsonl').open('xb') as final:
        final.writelines(outcomes)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
