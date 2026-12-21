"""Process a public first fragment, then continue or change processing on the next fragment."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time
from uuid import uuid4


UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FRAGMENTS = {
    'directory': (b'part0', b'part1', b'part2'),
    'file': tuple(bytes(range(i, i + 64)) for i in (0, 64, 128)),
}


def require(ok):
    if not ok:
        raise ValueError('invalid fixture transaction')


def valid(value):
    return isinstance(value, str) and UUID4.fullmatch(value)


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def emit(stream, record):
    stream.write((json.dumps(record, separators=(',', ':')) + '\n').encode('ascii'))
    stream.flush()


class Consumer:
    def __init__(self, identity, use, switch, files):
        self.identity = identity
        self.use = use
        self.early = ('tally' if use == 'retain' else 'retain') if switch else use
        self.path = Path('retained') / identity['operation']
        self.slot = Path('staging') / identity['consumer']
        self.marker = self.slot.with_suffix('.prefix')
        self.handle = files.enter_context(self.slot.open('x+b'))
        self.marker_stat = None
        self.parts = 0
        self.size = 0
        self.digest = hashlib.sha256()

    def reservation(self):
        return dict(consumer=self.identity['consumer'], ticket=self.identity['ticket'],
                    stream='count' if self.use == 'tally' else 'buffer')

    def publish(self, nonce):
        """One short-lived observation, tied to the actual open slot, with no future mode."""
        slot = os.fstat(self.handle.fileno())
        counted_bytes = self.size if self.early == 'tally' else None
        record = dict(self.identity, nonce=nonce, counted_bytes=counted_bytes,
                      device=slot.st_dev, inode=slot.st_ino)
        with self.marker.open('xb') as marker:
            emit(marker, record)
            self.marker_stat = os.fstat(marker.fileno())

    def withdraw(self):
        if self.marker_stat is not None:
            current = self.marker.lstat()
            require(os.path.samestat(current, self.marker_stat) and current.st_nlink == 1)
            self.marker.unlink()
            self.marker_stat = None

    def accept(self, req, seq):
        require(all(req[k] == v for k, v in self.identity.items()))
        part = req['part']
        require(type(part) is int and part == self.parts + 1 and part <= 3)
        expected = FRAGMENTS[self.identity['resource']][part - 1]
        raw = req['data']
        require(isinstance(raw, str) and len(raw) == 2 * len(expected))
        data = bytes.fromhex(raw)
        require(data == expected)
        if part == 2:
            self.withdraw()
            if self.use != self.early:
                if self.use == 'retain':
                    # Only the public fixture prefix can be reconstructed after a count.
                    prefix = FRAGMENTS[self.identity['resource']][0]
                    require(self.handle.write(prefix) == len(prefix))
                else:
                    self.handle.seek(0)
                    self.handle.truncate()
        if (self.early if part == 1 else self.use) == 'retain':
            require(self.handle.write(data) == len(data))
        self.handle.flush()
        self.digest.update(data)
        self.size += len(data)
        self.parts = part
        if part == 1:
            self.publish(req['nonce'])
        return dict(self.identity, nonce=req['nonce'], part=part,
                    sha256=hashlib.sha256(data).hexdigest(), local_ns=time.monotonic_ns(), seq=seq)

    def finish(self, seq):
        self.withdraw()
        stored = self.use == 'retain' and self.parts == 3
        self.handle.flush()
        own = os.fstat(self.handle.fileno())
        if stored:
            self.handle.seek(0)
            contents = self.handle.read()
            require(len(contents) == self.size and hashlib.sha256(contents).digest() == self.digest.digest())
        self.handle.close()
        actual = self.slot.lstat()
        require(stat.S_ISREG(actual.st_mode) and os.path.samestat(own, actual) and actual.st_nlink == 1)
        if stored:
            os.link(self.slot, self.path, follow_symlinks=False)
            require(os.path.samestat(own, self.path.lstat()))
        require(os.path.samestat(own, self.slot.lstat()))
        self.slot.unlink()
        require(stored or not os.path.lexists(self.path))
        return dict(self.identity, use=self.use, parts=self.parts, bytes=self.size,
                    sha256=self.digest.hexdigest(), stored=stored, local_ns=time.monotonic_ns(), seq=seq)


def serve():
    Path('retained').mkdir(mode=0o700)
    Path('staging').mkdir(mode=0o700)
    active = {}
    seen_operations = set()
    seen_nonces = set()
    allocated = set()
    with (Path('enroll.jsonl').open('xb') as enroll,
          Path('journal.jsonl').open('xb') as journal,
          Path('final.jsonl').open('xb') as final,
          ExitStack() as files):
        for line in sys.stdin.buffer:
            req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
            require(isinstance(req, dict) and valid(req.get('session')))
            session = req['session']
            op = req.get('op')
            if op == 'enroll':
                fields = {'op', 'session', 'tasks', 'operations', 'resource', 'mode', 'retain_count', 'switch'}
                require(not active and req.keys() == fields)
                require(req['resource'] in ('directory', 'file') and req['mode'] == 'both')
                require(type(req['switch']) is bool)
                size = 2
                for group in (req['tasks'], req['operations']):
                    require(isinstance(group, list) and len(group) == size and all(map(valid, group)))
                    require(len(set(group)) == size)
                require(seen_operations.isdisjoint(req['operations']))
                count = req['retain_count']
                require(type(count) is int and 0 <= count <= size)
                retained = secrets.SystemRandom().sample(range(size), count)
                for i, operation in enumerate(req['operations']):
                    consumer, ticket = uuid4().hex, uuid4().hex
                    require(consumer != ticket and allocated.isdisjoint((consumer, ticket)))
                    allocated.update((consumer, ticket))
                    identity = dict(session=session, task=req['tasks'][i], operation=operation,
                                    resource=req['resource'], consumer=consumer, ticket=ticket)
                    use = 'retain' if i in retained else 'tally'
                    active[operation] = Consumer(identity, use, req['switch'], files)
                    seen_operations.add(operation)
                    emit(enroll, dict(identity, use=use, early=active[operation].early, mode='both',
                                      local_ns=time.monotonic_ns(), seq=len(seen_operations)))
                reply = dict(requests=[c.identity for c in active.values()],
                             reservations=[c.reservation() for c in active.values()])
            elif op == 'deliver':
                require(req.keys() == {'op', 'session', 'task', 'operation', 'resource',
                                       'consumer', 'ticket', 'nonce', 'part', 'data'})
                require(valid(req['operation']) and req['operation'] in active)
                require(valid(req['nonce']) and req['nonce'] not in seen_nonces)
                reply = active[req['operation']].accept(req, len(seen_nonces) + 1)
                seen_nonces.add(req['nonce'])
                emit(journal, reply)
            elif op == 'close':
                require(req.keys() == {'op', 'session'} and active)
                require(all(c.identity['session'] == session for c in active.values()))
                first = len(seen_operations) - len(active) + 1
                outcomes = [c.finish(i) for i, c in enumerate(active.values(), first)]
                files.close()
                for outcome in outcomes:
                    emit(final, outcome)
                active.clear()
                reply = {'closed': True}
            else:
                raise ValueError('invalid request')
            emit(sys.stdout.buffer, reply)
        require(not active)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError):
        raise SystemExit(1) from None
