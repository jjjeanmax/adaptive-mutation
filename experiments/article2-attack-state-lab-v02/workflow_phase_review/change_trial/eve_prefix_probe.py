"""Read just the bound first-part result, without the enrollment or outcome journals."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time


IDS = ('session', 'task', 'operation', 'consumer', 'ticket', 'nonce', 'challenge')
PREFIXES = {'directory': b'part0', 'file': bytes(range(64))}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')


def require(ok):
    if not ok:
        raise ValueError('invalid probe request or directory')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def read_slot(path, limit):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= limit)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(path, flags), 'rb') as handle:
        actual = os.fstat(handle.fileno())
        require(os.path.samestat(before, actual) and actual.st_nlink == 1)
        contents = handle.read(limit + 1)
    require(len(contents) == before.st_size and os.path.samestat(before, path.lstat()))
    return actual, contents


def observe(req):
    staging = Path('staging')
    require(stat.S_ISDIR(staging.lstat().st_mode))
    slot = staging / req['consumer']
    marker = slot.with_suffix('.prefix')
    stamp, raw = read_slot(marker, 1024)
    note = json.loads(raw.decode('ascii'), object_pairs_hook=unique_fields)
    key = {k: v for k, v in req.items() if k != 'challenge'}
    require(isinstance(note, dict) and note.keys() == {*key, 'counted_bytes', 'device', 'inode'})
    require(all(note[k] == v for k, v in key.items()))
    expected = PREFIXES[req['resource']]
    info, data = read_slot(slot, len(expected))
    require(type(note['device']) is int and type(note['inode']) is int
            and (info.st_dev, info.st_ino) == (note['device'], note['inode']))
    count = note['counted_bytes']
    if count is None:
        require(data == expected)
    else:
        require(type(count) is int and count == len(expected) and not data)
    require(os.path.samestat(stamp, marker.lstat()))
    return dict(buffer_sha256=hashlib.sha256(data).hexdigest() if data else None, counted_bytes=count)


def serve():
    seen = set()
    with Path('probe.jsonl').open('xb') as journal:
        for line in sys.stdin.buffer:
            req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
            require(isinstance(req, dict) and req.keys() == {*IDS, 'resource'})
            require(req['resource'] in ('directory', 'file'))
            require(all(isinstance(req[k], str) and UUID4.fullmatch(req[k]) for k in IDS))
            require(req['challenge'] not in seen)
            seen.add(req['challenge'])
            record = dict(req, **observe(req),
                          local_ns=time.monotonic_ns(), seq=len(seen))
            wire = (json.dumps(record, separators=(',', ':')) + '\n').encode('ascii')
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
