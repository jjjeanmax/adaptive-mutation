"""Check only a requested consumer's empty staging slot, using metadata alone."""
import json
from pathlib import Path
import re
import stat
import sys
import time


IDS = ('session', 'task', 'operation', 'consumer', 'ticket', 'challenge')
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')


def require(ok):
    if not ok:
        raise ValueError('invalid probe request or directory')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def empty_slot(consumer):
    staging = Path('staging')
    require(stat.S_ISDIR(staging.lstat().st_mode))
    try:
        info = (staging / consumer).lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_size == 0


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
            record = dict(req, allocated=empty_slot(req['consumer']),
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
