"""Isolated receiving peer with receipt lookups and a separate reassembly journal."""
import hashlib
import json
from pathlib import Path
import re
import sys
import time


IDS = ('session', 'task', 'operation', 'nonce')
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FRAGMENTS = {
    'directory': (b'part0', b'part1', b'part2'),
    'file': tuple(bytes(range(i, i + 64)) for i in (0, 64, 128)),
}


def require(ok):
    if not ok:
        raise ValueError('invalid recipient input')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def emit(stream, record):
    stream.write((json.dumps(record, separators=(',', ':')) + '\n').encode('ascii'))
    stream.flush()


def outcome(role, op, key, parts):
    session, task, resource = key
    numbers = sorted(parts)
    assembled = b''.join(parts[n] for n in numbers)
    complete = numbers == [1, 2, 3] and assembled == b''.join(FRAGMENTS[resource])
    return dict(session=session, task=task, operation=op, resource=resource, role=role,
                parts=numbers, complete=complete, sha256=hashlib.sha256(assembled).hexdigest(),
                local_ns=time.monotonic_ns())


def serve(role):
    receipts = {}
    challenges = set()
    operations = {}
    with (Path('journal.jsonl').open('xb') as journal,
          Path('lookups.jsonl').open('xb') as lookups,
          Path('results.jsonl').open('xb') as results):
        for line in sys.stdin.buffer:
            req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
            require(isinstance(req, dict))
            if req.keys() == {'lookup', 'challenge'}:
                require(all(isinstance(v, str) and UUID4.fullmatch(v) for v in req.values()))
                challenge = req['challenge']
                require(challenge not in challenges and challenge != req['lookup'])
                challenges.add(challenge)
                answer = dict(req, role=role, record=receipts.get(req['lookup']),
                              local_ns=time.monotonic_ns(), seq=len(challenges))
                emit(lookups, answer)
                emit(sys.stdout.buffer, answer)
                continue

            require(req.keys() == {*IDS, 'resource', 'part', 'data'})
            require(all(isinstance(req[k], str) and UUID4.fullmatch(req[k]) for k in IDS))
            resource, part = req['resource'], req['part']
            require(resource in ('directory', 'file') and type(part) is int and 1 <= part <= 3)
            op, nonce = req['operation'], req['nonce']
            require(nonce not in receipts)
            key = (req['session'], req['task'], resource)
            bound, parts = operations.setdefault(op, (key, {}))
            require(key == bound and part > max(parts, default=0))
            expected = FRAGMENTS[resource][part - 1]
            raw = req.pop('data')
            require(isinstance(raw, str) and len(raw) == 2 * len(expected))
            data = bytes.fromhex(raw)
            require(data == expected)
            parts[part] = data
            receipt = dict(req, role=role, sha256=hashlib.sha256(data).hexdigest(),
                           local_ns=time.monotonic_ns(), seq=len(receipts) + 1)
            emit(journal, receipt)
            receipts[nonce] = receipt
            if part == 3:
                emit(results, outcome(role, op, key, parts))
            emit(sys.stdout.buffer, receipt)
    with Path('closed.jsonl').open('xb') as closed:
        for op, (key, parts) in operations.items():
            emit(closed, outcome(role, op, key, parts))


if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in ('service', 'exercise'):
        raise SystemExit(2)
    try:
        serve(sys.argv[1])
    except (ValueError, OSError):
        raise SystemExit(1) from None
