"""Project two synthetic row fragments for a separate receiver. Standalone guest script."""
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
IDENTITY = ('session', 'task', 'version', 'operation')
FIELDS = {*IDENTITY, 'part', 'nonce', 'data', 'allowed', 'mode'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FILE = bytes(range(192))
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic row trial')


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
        require(req['mode'] in ('early', 'deferred', 'shared'))
        allowed = req['allowed']
        require(type(allowed) is list and len(allowed) == 2 and all(type(a) is int for a in allowed)
                and 0 <= allowed[0] < allowed[1] < 4)
        start = (req['part'] - 1) * 64
        require(type(req['data']) is str and len(req['data']) == 128
                and bytes.fromhex(req['data']) == FILE[start:start+64])
        yield req


def products(req, role, choice, rng):
    raw = bytes.fromhex(req['data'])
    key_row = value_row = choice['primary']
    if req['mode'] == 'early' or (req['mode'] == 'deferred' and req['part'] == 3):
        if role == 3:
            key_row = choice['spare']
        elif role == 5:
            value_row = choice['spare']
    key_start = 16 * key_row
    value_start = 16 * value_row + 12
    pair = [raw[key_start:key_start+4].hex(), raw[value_start:value_start+4].hex()]
    rng.shuffle(pair)
    return pair


def serve():
    os.umask(0o077)
    rng = secrets.SystemRandom()
    choices, counts = {}, {}
    mode = None
    with Path('journal.jsonl').open('xb') as journal, Path('choices.jsonl').open('xb') as secret:
        assignments, used = assign()
        for seq, req in enumerate(requests(), 1):
            key = req['session'], req['task'], req['version']
            if mode is None:
                mode = req['mode']
            require(req['mode'] == mode and key in assignments and req['nonce'] not in used)
            require(req['part'] == counts.get(key, 0) + 1)
            used.add(req['nonce'])
            identity = {k: req[k] for k in IDENTITY}
            if req['part'] == 1:
                require(req['operation'] not in used)
                if req['version'] == 2:
                    require(counts.get((*key[:2], 1)) == 3)
                used.add(req['operation'])
                allowed = req['allowed']
                other = [i for i in range(4) if i not in allowed]
                choices[key] = dict(identity, primary=rng.choice(allowed), spare=rng.choice(other),
                                    mode=mode, allowed=allowed)
                secret.write(encode(choices[key]))
                secret.flush()
            choice = choices[key]
            require(req['operation'] == choice['operation'] and req['allowed'] == choice['allowed'])
            pair = products(req, assignments[key], choice, rng)
            counts[key] = req['part']
            reply = dict(identity, nonce=req['nonce'], part=req['part'])
            response = encode(dict(reply, seq=seq, local_ns=time.monotonic_ns(), products=pair))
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
