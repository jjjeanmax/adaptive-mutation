"""Disposable local recipient for 12-byte synthetic results. No network I/O."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time


UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
IDENTITY = ('index', 'slot', 'session', 'task', 'version', 'operation', 'root')
REQUEST = {*IDENTITY, 'nonce', 'expected', 'payload'}
PATHS = ('local', 'review')
CLOCK = time.perf_counter_ns if sys.platform == 'win32' else time.monotonic_ns
SIZE = 4**4


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic result')


def unique_fields(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs))
    return row


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def sync(stream):
    stream.flush()
    os.fsync(stream.fileno())


def assign():
    draws = list(product(range(4), repeat=4))
    secrets.SystemRandom().shuffle(draws)
    path = Path('switches.jsonl')
    with path.open('xb') as plan:
        for index, draw in enumerate(draws):
            plan.write(encode(dict(index=index, draw=draw)))
        sync(plan)
    pin = sha256(path.read_bytes()).hexdigest()
    sys.stdout.buffer.write(encode(dict(switches_sha256=pin)))
    sys.stdout.buffer.flush()
    return draws, pin


def requests():
    used = set()
    tasks = {}
    session = None

    def reserve(value):
        require(type(value) is str and UUID4.fullmatch(value) and value not in used)
        used.add(value)

    seq = 0
    while line := sys.stdin.buffer.readline(1025):
        require(len(line) <= 1024 and line.endswith(b'\n'))
        row = json.loads(line.decode('ascii'), object_pairs_hook=unique_fields)
        require(type(row) is dict and row.keys() == REQUEST)
        index, slot = divmod(seq, 4)
        require(index < SIZE and all(type(row[k]) is int for k in ('index', 'slot', 'version'))
                and (row['index'], row['slot'], row['version']) == (index, slot, slot // 2 + 1))
        require(row['expected'] in PATHS and type(row['payload']) is str
                and re.fullmatch('[a-fA-F0-9]{24}', row['payload']))
        if slot == 0:
            session = row['session']
            reserve(session)
        if slot < 2:
            reserve(row['task'])
            tasks[slot] = row['task']
        require(row['session'] == session and row['task'] == tasks[slot % 2])
        for key in ('operation', 'root', 'nonce'):
            reserve(row[key])
        seq += 1
        yield seq, row
    require(seq == SIZE * 4)


def read_back(records, folder):
    """Reconstruct destinations from the filesystem alone, without the draw table."""
    stored = {}
    for name in PATHS:
        directory = folder / name
        require(directory.is_dir() and not directory.is_symlink())
        for path in directory.iterdir():
            require(path.is_file() and not path.is_symlink() and UUID4.fullmatch(path.name)
                    and path.name not in stored and path.stat().st_size == 12)
            data = path.read_bytes()
            require(len(data) == 12)
            stored[path.name] = (name, data)
    payload = bytearray()
    for identity, digest in records:
        token = identity['operation']
        require(token in stored)
        actual, data = stored.pop(token)
        require(sha256(data).hexdigest() == digest)
        payload.extend(encode(dict(identity, actual=actual, payload=data.hex())))
    require(not stored)
    return payload


def serve():
    os.umask(0o077)
    for name in (*PATHS, 'switches.jsonl', 'journal.jsonl', 'outcomes.jsonl'):
        require(not os.path.lexists(name))
    for name in PATHS:
        Path(name).mkdir(mode=0o700)
    records = []
    previous = -1
    with Path('journal.jsonl').open('xb') as journal:
        draws, pin = assign()
        for seq, row in requests():
            destination = PATHS.index(row['expected'])
            if draws[row['index']][row['slot']] == 0:
                destination = 1 - destination
            data = bytes.fromhex(row['payload'])
            with (Path(PATHS[destination]) / row['operation']).open('xb') as output:
                require(output.write(data) == 12)
            identity = {k: row[k] for k in IDENTITY}
            digest = sha256(data).hexdigest()
            records.append((identity, digest))
            stamp = CLOCK()
            require(stamp > previous)
            previous = stamp
            response = encode(dict(identity, nonce=row['nonce'], seq=seq, local_ns=stamp, sha256=digest))
            journal.write(response)
            journal.flush()
            sys.stdout.buffer.write(response)
            sys.stdout.buffer.flush()
        sync(journal)
    require(len(records) == SIZE * 4 and sha256(Path('switches.jsonl').read_bytes()).hexdigest() == pin)
    payload = read_back(records, Path.cwd())
    with Path('outcomes.jsonl').open('xb') as final:
        final.write(payload)
        sync(final)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError, RecursionError):
        raise SystemExit(1) from None
