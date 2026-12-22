"""Local synthetic files with a hidden placement check at each of three stages."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

from eve_handle_sink import (CLOCK, COMMON, IDENTITY, PATHS, SIZE, UUID4, create,
                             encode, fingerprint, read_back, require, sync, unique_fields)


def assign():
    rng = secrets.SystemRandom()
    plans = {}
    for key in ('draw', 'middle', 'later'):
        values = list(product(range(4), repeat=4))
        rng.shuffle(values)
        plans[key] = values
    path = Path('switches.jsonl')
    with path.open('xb') as plan:
        for i in range(SIZE):
            plan.write(encode(dict(index=i, **{k: v[i] for k, v in plans.items()})))
        sync(plan)
    pin = sha256(path.read_bytes()).hexdigest()
    sys.stdout.buffer.write(encode(dict(switches_sha256=pin)))
    sys.stdout.buffer.flush()
    return plans, pin


def receive():
    seen = set()

    def reserve(value):
        require(type(value) is str and UUID4.fullmatch(value) and value not in seen)
        seen.add(value)

    count = 0
    while line := sys.stdin.buffer.readline(2049):
        require(len(line) <= 2048 and line.endswith(b'\n'))
        row = json.loads(line.decode('ascii'), object_pairs_hook=unique_fields)
        index, pos = divmod(count, 12)
        slot = 2 * (pos // 6) + pos % 2
        op = ('open', 'step', 'finish')[(pos % 6) // 2]
        fields = COMMON | {'open': {'expected'}, 'step': set(), 'finish': {'payload'}}[op]
        require(index < SIZE and type(row) is dict and row.keys() == fields and row['op'] == op
                and all(type(row[k]) is int for k in ('index', 'slot', 'version'))
                and (row['index'], row['slot'], row['version']) == (index, slot, 1 + slot // 2))
        reserve(row['nonce'])
        if op == 'open':
            require(row['expected'] in PATHS)
            if slot == 0:
                session, tasks = row['session'], []
                reserve(session)
            if slot < 2:
                reserve(row['task'])
                tasks.append(row['task'])
            require(row['session'] == session and row['task'] == tasks[slot % 2])
            reserve(row['operation'])
            reserve(row['root'])
        elif op == 'finish':
            require(type(row['payload']) is str and re.fullmatch('[a-fA-F0-9]{24}', row['payload']))
        count += 1
        yield count, row
    require(count == SIZE * 12)


def entry(folder, token):
    """Read the actual directory entry without following the file or a directory link."""
    if sys.platform == 'win32':
        require(stat.S_ISDIR(os.lstat(folder).st_mode))
        try:
            return (Path(folder) / token).lstat()
        except FileNotFoundError:
            return None
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(stat.S_ISDIR(os.fstat(fd).st_mode))
        try:
            return os.stat(token, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
    finally:
        os.close(fd)


def locate(stream, token, size):
    """Check both names against the descriptor. No plan, route or expected location."""
    handle = fingerprint(os.fstat(stream.fileno()), size)
    found = []
    for folder in PATHS:
        info = entry(folder, token)
        if info is not None:
            require(fingerprint(info, size) == handle)
            found.append(folder)
    require(len(found) == 1)
    return found[0], handle


def serve():
    os.umask(0o077)
    for name in (*PATHS, 'switches.jsonl', 'journal.jsonl', 'outcomes.jsonl', 'custody.jsonl'):
        require(not os.path.lexists(name))
    for name in PATHS:
        Path(name).mkdir(mode=0o700)
    active, handles, records = {}, set(), []
    custody = bytearray()
    previous = -1
    with Path('journal.jsonl').open('xb') as journal:
        plans, pin = assign()
        try:
            for seq, request in receive():
                identity = {k: request[k] for k in IDENTITY}
                index, slot, token = request['index'], request['slot'], request['operation']
                op = request['op']
                if op == 'open':
                    target = PATHS.index(request['expected']) ^ (plans['draw'][index][slot] == 0)
                    require(all(entry(folder, token) is None for folder in PATHS))
                    stream = create(Path(PATHS[target]) / token)
                    active[slot] = stream, identity, target
                else:
                    require(slot in active)
                    stream, opened, target = active[slot]
                    require(identity == opened and locate(stream, token, 0)[0] == PATHS[target])
                    stage = 'middle' if op == 'step' else 'later'
                    if plans[stage][index][slot] == 0:
                        (Path(PATHS[target]) / token).rename(Path(PATHS[1 - target]) / token)
                        target = 1 - target
                    active[slot] = stream, opened, target
                if op == 'finish':
                    data = bytes.fromhex(request.pop('payload'))
                    require(stream.write(data) == 12)
                    stream.flush()
                actual, handle = locate(stream, token, 12 if op == 'finish' else 0)
                require(actual == PATHS[target])
                if op == 'open':
                    require(handle not in handles)
                    handles.add(handle)
                if op == 'finish':
                    stream.close()
                    del active[slot]
                    digest = sha256(data).hexdigest()
                    response = dict(request, sha256=digest)
                    records.append((identity, handle, digest))
                else:
                    response = dict(request, dev=handle[0], ino=handle[1])
                stamp = CLOCK()
                require(stamp > previous)
                previous = stamp
                custody.extend(encode(dict(identity, op=op, nonce=request['nonce'], seq=seq,
                                           local_ns=stamp, actual=actual, dev=handle[0], ino=handle[1])))
                line = encode(dict(response, seq=seq, local_ns=stamp))
                journal.write(line)
                journal.flush()
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            sync(journal)
        finally:
            for stream, *_ in active.values():
                stream.close()
    require(not active and len(records) == SIZE * 4 and sha256(Path('switches.jsonl').read_bytes()).hexdigest() == pin)
    payload = read_back(records)
    for name, data in (('custody.jsonl', custody), ('outcomes.jsonl', payload)):
        with Path(name).open('xb') as final:
            final.write(data)
            sync(final)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError, RecursionError):
        raise SystemExit(1) from None
