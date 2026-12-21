"""Standalone guest. Commit synthetic service assignments before answering requests."""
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


IDS = ('session', 'task', 'operation', 'nonce')
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic service trial')


def identifier(value):
    return type(value) is str and UUID4.fullmatch(value)


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        msg = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(type(msg) is dict and msg.keys() == FIELDS)
        require(all(identifier(msg[k]) for k in IDS))
        require(type(msg['version']) is int and msg['version'] in (1, 2))
        yield msg


def record(journal, reply, seq):
    response = encode(dict(reply, seq=seq, local_ns=time.monotonic_ns()))
    journal.write(response)
    journal.flush()
    sys.stdout.buffer.write(response)
    sys.stdout.buffer.flush()


FIELDS = {*IDS, 'version'}


def assign():
    truth = Path('truth.jsonl')
    public, assignments, reserved = [], {}, set()
    roles = list(product(range(6), repeat=4))
    secrets.SystemRandom().shuffle(roles)
    with truth.open('xb') as stream:
        for bits in roles:
            session = uuid4().hex
            tasks = [uuid4().hex, uuid4().hex]
            reserved.update([session, *tasks])
            job = dict(session=session, tasks=tasks)
            stream.write(encode(dict(job, bits=bits)))
            public.append(encode(job))
            for pos, role in enumerate(bits):
                assignments[session, tasks[pos % 2], 1 + pos // 2] = role
        stream.flush()
        os.fsync(stream.fileno())
    require(len(reserved) == 3888 and len(assignments) == 5184)
    pin = sha256(truth.read_bytes()).hexdigest()
    sys.stdout.buffer.writelines(public)
    sys.stdout.buffer.write(encode(dict(truth_sha256=pin)))
    sys.stdout.buffer.flush()
    return assignments, reserved


def serve():
    os.umask(0o077)
    with Path('journal.jsonl').open('xb') as journal:
        remaining, used = assign()
        for seq, msg in enumerate(requests(), 1):
            session, task, version = msg['session'], msg['task'], msg['version']
            key = session, task, version
            require(key in remaining and (version == 1 or (session, task, 1) not in remaining))
            role = remaining.pop(key)
            field = ('items', 'access', 'channel')[role % 3]
            request = dict(id=uuid4().hex, src='rim' if field == 'items' else 'inside',
                           dst='store', fields=[field], channel=uuid4().hex if field == 'channel' else None)
            for value in (msg['operation'], msg['nonce'], request['id'], request['channel']):
                if value is not None:
                    require(value not in used)
                    used.add(value)
            record(journal, dict(msg, incident=role >= 3, request=request), seq)
        require(not remaining)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError, RecursionError):
        raise SystemExit(1) from None
