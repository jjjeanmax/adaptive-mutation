"""Passive inotify reader for two empty folders in a disposable Linux fixture."""
import ctypes
import json
import os
import re
import stat
import struct
import sys
import time


PATHS = ('local', 'review')
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
PAIRS = 512
HEADER = struct.Struct('=iIII')
IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE = 0x40, 0x80, 0x100
IN_DELETE, IN_DELETE_SELF, IN_MOVE_SELF = 0x200, 0x400, 0x800
IN_Q_OVERFLOW, IN_ISDIR = 0x4000, 0x40000000
IN_ONLYDIR, IN_DONT_FOLLOW = 0x1000000, 0x2000000
MASK = (IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF |
        IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW)


def require(condition):
    if not condition:
        raise ValueError('inconsistent synthetic directory events')


def parse(raw, watches):
    """Decode complete kernel records. Reject loss, directories and unexpected masks."""
    events = []
    offset = 0
    while offset < len(raw):
        require(len(raw) - offset >= HEADER.size)
        wd, mask, cookie, size = HEADER.unpack_from(raw, offset)
        offset += HEADER.size
        require(mask in (IN_CREATE, IN_MOVED_FROM, IN_MOVED_TO) and wd in watches
                and 32 < size <= len(raw) - offset)
        name = raw[offset:offset + 32].decode('ascii')
        require(UUID4.fullmatch(name) and not any(raw[offset + 32:offset + size]))
        require((cookie == 0) == (mask == IN_CREATE))
        events.append((mask, name, watches[wd], cookie))
        offset += size
    return events


def read_pending(fd, watches):
    events = []
    while True:
        try:
            data = os.read(fd, 4096)
        except BlockingIOError:
            return events
        require(data)
        events.extend(parse(data, watches))
        require(len(events) <= 4)


def directories(root):
    identities = []
    for folder in PATHS:
        info = os.lstat(os.path.join(root, folder))
        require(stat.S_ISDIR(info.st_mode))
        identities.append((info.st_dev, info.st_ino))
    require(len(set(identities)) == 2 and identities[0][0] == identities[1][0])
    return identities


def empty():
    require(all(not os.listdir(path) for path in PATHS))


def install():
    require(sys.platform.startswith('linux'))
    initial = directories('.')
    empty()
    libc = ctypes.CDLL(None, use_errno=True)
    init = libc.inotify_init1
    init.restype, init.argtypes = ctypes.c_int, (ctypes.c_int,)
    add = libc.inotify_add_watch
    add.restype, add.argtypes = ctypes.c_int, (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
    fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
    require(fd >= 0)
    try:
        watches = {}
        for folder in PATHS:
            wd = add(fd, os.fsencode(folder), MASK)
            require(wd >= 0 and wd not in watches)
            watches[wd] = folder
        require(directories('.') == initial)
        empty()
        require(not read_pending(fd, watches))
        return fd, watches, initial
    except BaseException:
        os.close(fd)
        raise


class Observation:
    def __init__(self, root, initial):
        self.root, self.initial = root, initial
        self.names = {name: set() for name in PATHS}
        self.files = {}
        self.handles = set()
        self.cookies = set()
        self.pair = set()
        self.count = 0

    def check(self, tokens):
        require(directories(self.root) == self.initial)
        for name in PATHS:
            require(set(os.listdir(os.path.join(self.root, name))) == self.names[name])
        for token in tokens:
            folder, dev, ino = self.files[token]
            require(self.identify(folder, token) == (dev, ino))

    def identify(self, folder, token):
        info = os.lstat(os.path.join(self.root, folder, token))
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        return info.st_dev, info.st_ino

    def drain(self, records):
        creating = self.count % 3 == 0
        require(self.count < PAIRS * 3 and (len(records) == 2 if creating else len(records) <= 4))
        changed, pending, result = set(), {}, []
        for mask, token, folder, cookie in records:
            require(folder in PATHS and UUID4.fullmatch(token) and token not in changed)
            if creating:
                require(mask == IN_CREATE and cookie == 0 and token not in self.files)
                previous = None
                dev, ino = self.identify(folder, token)
                require((dev, ino) not in self.handles)
                self.handles.add((dev, ino))
            else:
                require(token in self.pair and cookie > 0 and cookie not in self.cookies)
                previous, dev, ino = self.files[token]
                if mask == IN_MOVED_FROM:
                    require(previous == folder and cookie not in pending and token not in pending.values())
                    pending[cookie] = token
                    continue
                require(mask == IN_MOVED_TO and previous != folder and pending.pop(cookie, None) == token)
                self.cookies.add(cookie)
                self.names[previous].remove(token)
            self.names[folder].add(token)
            self.files[token] = folder, dev, ino
            changed.add(token)
            result.append(dict(operation=token, previous=previous, current=folder,
                               dev=dev, ino=ino, cookie=cookie))
        require(not pending)
        if creating:
            self.pair = changed
        self.check(self.pair)
        self.count += 1
        return result

    def finish(self):
        require(self.count == PAIRS * 3 and len(self.files) == 2 * PAIRS)
        self.check(self.files)


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def request(line, used):
    require(len(line) <= 2048 and line.endswith(b'\n'))
    row = json.loads(line.decode('ascii'), object_pairs_hook=unique_fields)
    require(type(row) is dict and row.keys() == {'op', 'nonce'} and row['op'] == 'drain'
            and type(row['nonce']) is str and UUID4.fullmatch(row['nonce']) and row['nonce'] not in used)
    used.add(row['nonce'])
    return row


def serve():
    os.umask(0o077)
    fd, watches, initial = install()
    try:
        observation = Observation('.', initial)
        used, previous = set(), -1
        with open('events.jsonl', 'xb') as journal:
            print('{"ready":true}', flush=True)
            while line := sys.stdin.buffer.readline(2049):
                row = request(line, used)
                events = observation.drain(read_pending(fd, watches))
                require(not read_pending(fd, watches))
                stamp = time.monotonic_ns()
                require(stamp > previous)
                previous = stamp
                response = dict(row, seq=observation.count, local_ns=stamp, events=events)
                data = (json.dumps(response, separators=(',', ':')) + '\n').encode('ascii')
                journal.write(data)
                journal.flush()
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            observation.finish()
            require(not read_pending(fd, watches))
            os.fsync(journal.fileno())
    finally:
        os.close(fd)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError, RecursionError, AttributeError):
        raise SystemExit(1) from None
