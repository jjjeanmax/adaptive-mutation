"""Paired open files in a private synthetic directory, stdin/stdout only."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time


IDENTITY = ('index', 'slot', 'session', 'task', 'version', 'operation', 'root')
COMMON = {*IDENTITY, 'nonce', 'op'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
PATHS = ('local', 'review')
SIZE = 4**4
CLOCK = time.perf_counter_ns if sys.platform == 'win32' else time.monotonic_ns


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic open-file exchange')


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
    rng = secrets.SystemRandom()
    draws = list(product(range(4), repeat=4))
    later = draws.copy()
    rng.shuffle(draws)
    rng.shuffle(later)
    path = Path('switches.jsonl')
    with path.open('xb') as plan:
        for i in range(SIZE):
            plan.write(encode(dict(index=i, draw=draws[i], later=later[i])))
        sync(plan)
    pin = sha256(path.read_bytes()).hexdigest()
    sys.stdout.buffer.write(encode(dict(switches_sha256=pin)))
    sys.stdout.buffer.flush()
    return draws, later, pin


def create(path):
    if sys.platform != 'win32':
        return path.open('xb')
    # Windows requires delete sharing for renaming a file while its
    # original descriptor remains open. Keep exclusive CREATE_NEW.
    import ctypes
    from ctypes import wintypes
    import msvcrt
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    create_file = api.CreateFileW
    create_file.restype = wintypes.HANDLE
    create_file.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    handle = create_file(str(path.absolute()), 0x40000000, 1 | 2 | 4, None, 1, 0x80, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except OSError:
        api.CloseHandle(wintypes.HANDLE(handle))
        raise
    return os.fdopen(fd, 'wb')


def fingerprint(info, size):
    require(stat.S_ISREG(info.st_mode) and info.st_size == size and info.st_nlink == 1)
    return info.st_dev, info.st_ino


def receive():
    seen = set()
    tasks = {}
    session = None

    def reserve(value):
        require(type(value) is str and UUID4.fullmatch(value) and value not in seen)
        seen.add(value)

    count = 0
    while line := sys.stdin.buffer.readline(2049):
        require(len(line) <= 2048 and line.endswith(b'\n'))
        row = json.loads(line.decode('ascii'), object_pairs_hook=unique_fields)
        index, pos = divmod(count, 8)
        slot = 2 * (pos // 4) + pos % 2
        opening = pos % 4 < 2
        fields = COMMON | ({'expected'} if opening else {'payload'})
        require(index < SIZE and type(row) is dict and row.keys() == fields
                and row['op'] == ('open' if opening else 'finish')
                and all(type(row[k]) is int for k in ('index', 'slot', 'version'))
                and (row['index'], row['slot'], row['version']) == (index, slot, 1 + slot // 2))
        reserve(row['nonce'])
        if opening:
            require(row['expected'] in PATHS)
            if slot == 0:
                session = row['session']
                reserve(session)
            if slot < 2:
                tasks[slot] = row['task']
                reserve(row['task'])
            require(row['session'] == session and row['task'] == tasks[slot % 2])
            reserve(row['operation'])
            reserve(row['root'])
        else:
            require(type(row['payload']) is str and re.fullmatch('[a-fA-F0-9]{24}', row['payload']))
        count += 1
        yield count, row
    require(count == SIZE * 8)


def read_back(records):
    """Reconstruct final destinations from files, without the routing plan."""
    stored = {}
    for name in PATHS:
        directory = Path(name)
        require(directory.is_dir() and not directory.is_symlink())
        for path in directory.iterdir():
            require(UUID4.fullmatch(path.name) and path.name not in stored)
            handle = fingerprint(path.lstat(), 12)
            with path.open('rb') as src:
                require(fingerprint(os.fstat(src.fileno()), 12) == handle)
                data = src.read(13)
            stored[path.name] = (name, handle, data)
    payload = bytearray()
    for identity, opened, digest in records:
        token = identity['operation']
        require(token in stored)
        actual, final, data = stored.pop(token)
        require(opened == final and sha256(data).hexdigest() == digest)
        payload.extend(encode(dict(identity, actual=actual, payload=data.hex(), dev=final[0], ino=final[1])))
    require(not stored)
    return payload


def serve():
    os.umask(0o077)
    for name in (*PATHS, 'switches.jsonl', 'journal.jsonl', 'outcomes.jsonl', 'handle_audit.jsonl'):
        require(not os.path.lexists(name))
    for name in PATHS:
        Path(name).mkdir(mode=0o700)
    active, handles, records = {}, set(), []
    previous = -1
    with Path('journal.jsonl').open('xb') as journal:
        draws, later, pin = assign()
        try:
            for seq, request in receive():
                identity = {k: request[k] for k in IDENTITY}
                index, slot, token = request['index'], request['slot'], request['operation']
                if request['op'] == 'open':
                    destination = PATHS.index(request['expected']) ^ int(draws[index][slot] == 0)
                    source = Path(PATHS[destination]) / token
                    other = Path(PATHS[1 - destination]) / token
                    require(not os.path.lexists(other))
                    stream = create(source)
                    active[slot] = (stream, identity, source, other)
                    handle = fingerprint(os.fstat(stream.fileno()), 0)
                    require(handle not in handles and fingerprint(source.lstat(), 0) == handle)
                    handles.add(handle)
                    response = dict(request, dev=handle[0], ino=handle[1])
                else:
                    require(slot in active)
                    stream, opened, source, other = active[slot]
                    require(identity == opened and not os.path.lexists(other))
                    handle = fingerprint(os.fstat(stream.fileno()), 0)
                    require(fingerprint(source.lstat(), 0) == handle)
                    if later[index][slot] == 0:
                        source = source.rename(other)
                    require(fingerprint(source.lstat(), 0) == handle)
                    data = bytes.fromhex(request.pop('payload'))
                    require(stream.write(data) == 12)
                    stream.flush()
                    require(fingerprint(os.fstat(stream.fileno()), 12) == handle)
                    stream.close()
                    del active[slot]
                    digest = sha256(data).hexdigest()
                    response = dict(request, sha256=digest)
                    records.append((identity, handle, digest))
                stamp = CLOCK()
                require(stamp > previous)
                previous = stamp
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
