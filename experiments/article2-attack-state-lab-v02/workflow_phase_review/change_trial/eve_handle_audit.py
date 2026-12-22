"""Observe two empty objects in the local synthetic fixture. No plan or label input."""
import json
import os
from pathlib import Path
import re
import stat
import sys
import time


FIELDS = {'index', 'slot', 'session', 'task', 'version', 'operation', 'root', 'nonce', 'op'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
PATHS = ('local', 'review')
CLOCK = time.perf_counter_ns if sys.platform == 'win32' else time.monotonic_ns
SIZE = 4**4


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic object audit')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def scan(finished):
    """Inspect both names, without assuming that either directory is correct."""
    names, empty = set(), {}
    for folder in PATHS:
        require(stat.S_ISDIR(os.lstat(folder).st_mode))
        with os.scandir(folder) as listing:
            for entry in listing:
                token = entry.name
                require(UUID4.fullmatch(token) and token not in names)
                names.add(token)
                if token in finished:
                    continue
                info = os.lstat(entry.path)
                require(stat.S_ISREG(info.st_mode) and info.st_size == 0 and info.st_nlink == 1)
                empty[token] = (folder, info.st_dev, info.st_ino)
    require(finished <= names and len(empty) == 2 and len({v[1:] for v in empty.values()}) == 2)
    return empty


def serve():
    os.umask(0o077)
    used, finished, handles = set(), set(), set()
    session, tasks = None, {}
    seq, previous = 0, -1
    pair = None

    def reserve(value):
        require(type(value) is str and UUID4.fullmatch(value) and value not in used)
        used.add(value)

    with Path('handle_audit.jsonl').open('xb') as log:
        while line := sys.stdin.buffer.readline(2049):
            require(len(line) <= 2048 and line.endswith(b'\n'))
            row = json.loads(line.decode('ascii'), object_pairs_hook=unique_fields)
            index, slot = divmod(seq, 4)
            require(index < SIZE and type(row) is dict and row.keys() == FIELDS and row['op'] == 'audit'
                    and all(type(row[k]) is int for k in ('index', 'slot', 'version'))
                    and (row['index'], row['slot'], row['version']) == (index, slot, 1 + slot // 2))
            if slot == 0:
                session = row['session']
                reserve(session)
            if slot < 2:
                reserve(row['task'])
                tasks[slot] = row['task']
            require(session == row['session'] and tasks[slot % 2] == row['task'])
            for key in ('operation', 'root', 'nonce'):
                reserve(row[key])
            current = scan(finished)
            if slot % 2 == 0:
                pair = current
            else:
                require(current == pair)
                finished.update(pair)
            token = row['operation']
            require(token in current)
            name, dev, ino = current[token]
            require((dev, ino) not in handles)
            handles.add((dev, ino))
            stamp = CLOCK()
            require(stamp > previous)
            previous = stamp
            seq += 1
            reply = dict(row, dev=dev, ino=ino, directory=name, seq=seq, local_ns=stamp)
            payload = (json.dumps(reply, separators=(',', ':')) + '\n').encode('ascii')
            log.write(payload)
            log.flush()
            sys.stdout.buffer.write(payload)
            sys.stdout.buffer.flush()
        require(seq == SIZE * 4 and len(finished) == seq)
        os.fsync(log.fileno())


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError, RecursionError):
        raise SystemExit(1) from None
