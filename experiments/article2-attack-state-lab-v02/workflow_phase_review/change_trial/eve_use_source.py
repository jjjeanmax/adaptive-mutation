"""Emit fixed synthetic products for a separate receiver. Standalone guest script."""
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


IDS = ('session', 'task', 'operation', 'nonce', 'slot', 'primary', 'second')
IDENTITY = ('session', 'task', 'version', 'operation', 'resource', 'slot')
CONTRACT = (*IDENTITY, 'primary', 'second', 'width', 'mode', 'mirror')
FIELDS = {*CONTRACT, 'part', 'nonce', 'data'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FILE = bytes(range(192))
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic use trial')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def assign():
    """Seal the private assignments before any public job description is released."""
    truth = Path('truth.jsonl')
    public, assignments = [], {}
    labels = list(product((0, 3, 5), repeat=4))
    secrets.SystemRandom().shuffle(labels)
    used = set()
    with truth.open('xb') as stream:
        for bits in labels:
            session = uuid4().hex
            tasks = [uuid4().hex, uuid4().hex]
            used.update([session, *tasks])
            job = dict(session=session, tasks=tasks, resource='file')
            stream.write(encode(dict(job, bits=bits)))
            public.append(encode(job))
            for pos, role in enumerate(bits):
                assignments[session, tasks[pos % 2], 1 + pos // 2] = role
        stream.flush()
        os.fsync(stream.fileno())
    require(len(used) == 243 and len(assignments) == 324)
    pin = sha256(truth.read_bytes()).hexdigest()
    sys.stdout.buffer.writelines(public)
    sys.stdout.buffer.write(encode(dict(truth_sha256=pin)))
    sys.stdout.buffer.flush()
    return assignments, used


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(isinstance(req, dict) and req.keys() == FIELDS)
        require(all(type(req[k]) is str and UUID4.fullmatch(req[k]) for k in IDS))
        require(type(req['version']) is int and req['version'] in (1, 2))
        require(type(req['part']) is int and 1 <= req['part'] <= 3)
        require(req['resource'] == 'file' and type(req['width']) is int and req['width'] in (4, 16))
        require(req['mode'] in ('early', 'deferred', 'reused'))
        require(type(req['mirror']) is bool)
        require(type(req['data']) is str and len(req['data']) == 128)
        yield req


def products(req, role):
    start = 64 * (req['part'] - 1)
    data = bytes.fromhex(req['data'])
    require(data == FILE[start:start+64])

    def transform(width):
        return b''.join(data[i:i+width] for i in range(0, 64, 16)).hex()

    primary = transform(req['width'])
    pairs = [[req['primary'], primary]]
    second = primary if req['mirror'] else None
    if role:
        extra = {3: 4, 5: 16}[role]
        mode = req['mode']
        if (mode == 'early' or (mode == 'deferred' and req['part'] == 3)
                or (mode == 'reused' and extra != req['width'])):
            second = transform(extra)
    if second is not None:
        pairs.append([req['second'], second])
    return sorted(pairs)


def serve():
    os.umask(0o077)
    contracts, counts = {}, {}
    with Path('journal.jsonl').open('xb') as journal:
        assignments, used = assign()
        for seq, req in enumerate(requests(), 1):
            key = req['session'], req['task'], req['version']
            require(key in assignments and req['nonce'] not in used)
            used.add(req['nonce'])
            contract = tuple(req[k] for k in CONTRACT)
            if key not in contracts:
                # Reserve both addresses even when the second will remain silent.
                reserved = {req[k] for k in ('operation', 'slot', 'primary', 'second')}
                require(len(reserved) == 4 and used.isdisjoint(reserved))
                if key[2] == 2:
                    require(counts.get((*key[:2], 1)) == 3)
                used.update(reserved)
                contracts[key], counts[key] = contract, 0
            require(contracts[key] == contract and req['part'] == counts[key] + 1)
            outputs = products(req, assignments[key])
            counts[key] += 1
            reply = {k: req[k] for k in (*IDENTITY, 'part', 'nonce')}
            response = encode(dict(reply, seq=seq, local_ns=time.monotonic_ns(), products=outputs))
            journal.write(response)
            journal.flush()
            sys.stdout.buffer.write(response)
            sys.stdout.buffer.flush()
    require(counts.keys() == assignments.keys() and all(count == 3 for count in counts.values()))


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError, RecursionError):
        raise SystemExit(1) from None
