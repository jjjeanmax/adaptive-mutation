"""Issue two permissible field pairs and activate one before the first read."""
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time


IDENTITY = ('session', 'task', 'version', 'operation')
FIELDS = {*IDENTITY, 'nonce'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
MAX_LINE = 1024
SESSIONS = 81
OPERATIONS = SESSIONS * 2 * 2


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic pair request')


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


def assign(rng):
    # Position is meaningful within each pair. The active work order is a separate draw.
    positions = rng.sample(range(4), 4)
    return [positions[:2], positions[2:]], rng.randrange(2)


def serve():
    os.umask(0o077)
    rng = secrets.SystemRandom()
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
            require(key not in jobs)
            require(version == 1 or (session, task, 1) in jobs)
            reserve(used, operation)
            pairs, active = assign(rng)
            jobs[key] = operation
            row = dict(req, pairs=pairs, active=active)
            wire = encode(dict(row, seq=seq, local_ns=time.monotonic_ns()))
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
    # With all upper bounds enforced, equality requires both versions of both tasks.
    require(len(sessions) == SESSIONS and len(jobs) == OPERATIONS)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
