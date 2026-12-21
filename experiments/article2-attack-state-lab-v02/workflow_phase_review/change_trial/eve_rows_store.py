"""Passive sink for fixed four-byte synthetic fields, verified again on EOF."""
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import sys
import time


IDENTITY = ('session', 'task', 'version', 'operation')
FIELDS = {*IDENTITY, 'nonce', 'part', 'products'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
MAX_LINE = 1024
SESSIONS = 81
OPERATIONS = SESSIONS * 2 * 2


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic row request')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(isinstance(req, dict) and req.keys() == FIELDS)
        for key in ('session', 'task', 'operation', 'nonce'):
            require(type(req[key]) is str and UUID4.fullmatch(req[key]))
        require(type(req['version']) is int and req['version'] in (1, 2))
        yield req


def reserve(used, value):
    require(value not in used)
    used.add(value)


def fragments(req):
    part, items = req['part'], req['products']
    require(type(part) is int and part in (1, 2, 3))
    require(type(items) is list and len(items) <= 2)
    source = bytes(range(192))[64 * (part - 1):64 * part]
    valid = {source[i:i + 4].hex() for row in range(0, 64, 16) for i in (row, row + 12)}
    require(all(type(s) is str and s in valid for s in items))
    require(len(items) == len(set(items)))
    return b''.join(bytes.fromhex(s) for s in items)


class Operation:
    def __init__(self, req):
        self.identity = {k: req[k] for k in IDENTITY}
        self.path = Path('objects') / req['operation']
        self.count = 0
        self.expected = b''

    def read(self):
        data = self.path.read_bytes()
        require(data == self.expected)
        return data

    def receive(self, req, data):
        require(req['operation'] == self.identity['operation'])
        require(req['part'] == self.count + 1)
        offset = len(self.expected)
        with self.path.open('ab' if self.count else 'xb') as f:
            require(f.write(data) == len(data))
        self.expected += data
        self.count += 1
        new = self.read()[offset:]
        return dict(self.identity, nonce=req['nonce'], part=self.count,
                    stored=[new[i:i + 4].hex() for i in range(0, len(new), 4)])

    def final(self):
        require(self.count == 3)
        return dict(self.identity, content=self.read().hex())


def serve():
    os.umask(0o077)
    Path('objects').mkdir(mode=0o700)
    sessions = defaultdict(set)
    used, jobs = set(), {}
    with Path('journal.jsonl').open('xb') as journal:
        for seq, req in enumerate(requests(), 1):
            session, task, version, operation = (req[k] for k in IDENTITY)
            reserve(used, req['nonce'])
            if session not in sessions:
                require(len(sessions) < SESSIONS)
                reserve(used, session)
            if task not in sessions[session]:
                require(len(sessions[session]) < 2)
                reserve(used, task)
                sessions[session].add(task)
            key = session, task, version
            data = fragments(req)
            if key not in jobs:
                require(req['part'] == 1)
                if version == 2:
                    first = jobs.get((session, task, 1))
                    require(first is not None and first.count == 3)
                reserve(used, operation)
                jobs[key] = Operation(req)
            row = jobs[key].receive(req, data)
            wire = encode(dict(row, seq=seq, local_ns=time.monotonic_ns()))
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
    # With all upper bounds enforced, equality requires both versions of both tasks.
    require(len(sessions) == SESSIONS and len(jobs) == OPERATIONS)
    outcomes = [encode(task.final()) for task in jobs.values()]
    with Path('final.jsonl').open('xb') as final:
        final.writelines(outcomes)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
