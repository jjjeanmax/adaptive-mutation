"""Single-role, local-clock peer for an isolated three-part transfer."""
import hashlib
import json
from pathlib import Path
import re
import sys
import time


IDS = ('session', 'task', 'operation', 'nonce')
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
PAGES = Path('pages')
NAMES = ('part0', 'part1', 'part2')
CONTENT = bytes(range(192))


def require(ok):
    if not ok:
        raise ValueError('invalid peer input or fixture')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(obj):
    return (json.dumps(obj, separators=(',', ':')) + '\n').encode('ascii')


def read_part(resource, part):
    if resource == 'directory':
        names = sorted(p.name for p in PAGES.iterdir())
        return names[part - 1].encode('ascii')
    with (PAGES / NAMES[0]).open('rb') as f:
        f.seek((part - 1) * 64)
        return f.read(64)


def serve(role):
    source = role == 'source'
    fields = {*IDS, 'resource', 'part'}
    if source:
        PAGES.mkdir(mode=0o700)
        for name in NAMES:
            with (PAGES / name).open('xb') as f:
                f.write(CONTENT)
    else:
        fields.add('data')
    operations = {}
    seen = set()
    with Path('journal.jsonl').open('xb') as journal:
        for seq, line in enumerate(sys.stdin.buffer, 1):
            req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
            require(isinstance(req, dict) and req.keys() == fields)
            require(all(isinstance(req[k], str) and UUID4.fullmatch(req[k]) for k in IDS))
            resource, part = req['resource'], req['part']
            require(resource in ('directory', 'file') and type(part) is int and 1 <= part <= 3)
            op, nonce = req['operation'], req['nonce']
            require(nonce not in seen)
            key = (req['session'], req['task'], resource)
            bound, previous = operations.get(op, (key, 0))
            require(key == bound and (part == previous + 1 if source else part > previous))

            expected = (NAMES[part - 1].encode('ascii') if resource == 'directory'
                        else CONTENT[(part - 1) * 64:part * 64])
            if source:
                data = read_part(resource, part)
            else:
                raw = req.pop('data')
                require(isinstance(raw, str) and len(raw) == 2 * len(expected))
                data = bytes.fromhex(raw)
            require(data == expected)
            operations[op] = (key, part)
            seen.add(nonce)
            record = dict(req, role=role, sha256=hashlib.sha256(data).hexdigest(),
                          local_ns=time.monotonic_ns(), seq=seq)
            journal.write(encode(record))
            journal.flush()
            if source:
                record['data'] = data.hex()
            sys.stdout.buffer.write(encode(record))
            sys.stdout.buffer.flush()


if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in ('source', 'service', 'exercise'):
        raise SystemExit(2)
    try:
        serve(sys.argv[1])
    except (ValueError, OSError):
        raise SystemExit(1) from None
