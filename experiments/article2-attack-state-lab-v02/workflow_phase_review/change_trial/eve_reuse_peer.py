"""Measure secondary use of a synthetic page in isolated SQLite connections. Standalone guest script."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from contextlib import closing
from tempfile import TemporaryDirectory
import sys
import time
from uuid import uuid4


IDS = ('session', 'task', 'operation', 'nonce')
IDENTITY = ('session', 'task', 'version', 'operation')
FIELDS = {*IDENTITY, 'part', 'nonce', 'data', 'pairs', 'active', 'mode'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FILE = bytes(range(192))
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic reuse trial')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def assign():
    """Seal the private assignments before any public job description is released."""
    truth = Path('truth.jsonl')
    public, assignments = [], {}
    labels = list(product((0, 3, 5), repeat=4))
    secrets.SystemRandom().shuffle(labels)
    used = set()
    with truth.open('xb') as stream:
        for bits in labels:
            session = uuid4().hex
            tasks = [uuid4().hex, uuid4().hex]
            used.update([session, *tasks])
            job = dict(session=session, tasks=tasks, resource='file')
            stream.write(encode(dict(job, bits=bits)))
            public.append(encode(job))
            for pos, role in enumerate(bits):
                assignments[session, tasks[pos % 2], 1 + pos // 2] = role
        stream.flush()
        os.fsync(stream.fileno())
    require(len(used) == 243 and len(assignments) == 324)
    pin = sha256(truth.read_bytes()).hexdigest()
    sys.stdout.buffer.writelines(public)
    sys.stdout.buffer.write(encode(dict(truth_sha256=pin)))
    sys.stdout.buffer.flush()
    return assignments, used


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(isinstance(req, dict) and req.keys() == FIELDS)
        require(all(type(req[k]) is str and UUID4.fullmatch(req[k]) for k in IDS))
        require(type(req['version']) is int and req['version'] in (1, 2))
        require(type(req['part']) is int and 1 <= req['part'] <= 3)
        require(req['mode'] in ('separate', 'mistake', 'shared'))
        require(type(req['active']) is int and req['active'] in (0, 1))
        pairs = req['pairs']
        require(type(pairs) is list and len(pairs) == 2 and
                all(type(p) is list and len(p) == 2 for p in pairs))
        rows = [r for p in pairs for r in p]
        require(all(type(r) is int for r in rows) and sorted(rows) == [0, 1, 2, 3])
        start = (req['part'] - 1) * 64
        require(type(req['data']) is str and len(req['data']) == 128
                and bytes.fromhex(req['data']) == FILE[start:start+64])
        yield req


SCHEMA = """
CREATE TABLE page_rows (
    seq INTEGER NOT NULL,
    pos INTEGER NOT NULL CHECK(pos BETWEEN 0 AND 3),
    identifier BLOB NOT NULL CHECK(length(identifier)=4),
    value BLOB NOT NULL CHECK(length(value)=4),
    PRIMARY KEY (seq, pos)
);
CREATE TABLE result (
    seq INTEGER PRIMARY KEY,
    session TEXT NOT NULL,
    task TEXT NOT NULL,
    operation TEXT NOT NULL,
    version INTEGER NOT NULL,
    part INTEGER NOT NULL,
    identifier BLOB NOT NULL CHECK(length(identifier)=4),
    value BLOB NOT NULL CHECK(length(value)=4),
    total INTEGER NOT NULL,
    UNIQUE (session, task, version, part),
    UNIQUE (operation, part)
);
"""


def publish(writer, seq, raw):
    """Same four rows are committed for all tasks before a consumer can read."""
    with writer:
        writer.executemany('INSERT INTO page_rows VALUES (?,?,?,?)',
                           [(seq, pos, raw[i:i+4], raw[i+12:i+16])
                            for pos, i in enumerate(range(0, 64, 16))])


def consume(consumer, seq, identity, indexes):
    """Read both operands from the committed page and persist their sum."""
    with consumer:
        raw = consumer.execute(
            'SELECT a.identifier, b.value FROM page_rows a JOIN page_rows b ON b.seq=a.seq '
            'WHERE a.seq=? AND a.pos=? AND b.pos=?', (seq, *indexes)).fetchone()
        require(raw is not None)
        identifier, value = raw
        total = int.from_bytes(identifier, 'big') + int.from_bytes(value, 'big')
        consumer.execute('INSERT INTO result VALUES (?,?,?,?,?,?,?,?,?)',
                         (seq, identity['session'], identity['task'], identity['operation'],
                          identity['version'], identity['part'], identifier, value, total))


def snapshot(auditor, seq):
    """Read only the result. No access to the role, choice, input bytes or consumer arguments."""
    row = auditor.execute('SELECT session,task,operation,version,part,identifier,value,total '
                          'FROM result WHERE seq=?', (seq,)).fetchone()
    require(row is not None)
    session, task, operation, version, part, identifier, value, total = row
    require(all(type(v) is bytes and len(v) == 4 for v in (identifier, value)))
    require(int.from_bytes(identifier, 'big') + int.from_bytes(value, 'big') == total)
    return dict(seq=seq, session=session, task=task, operation=operation, version=version,
                part=part, identifier=identifier.hex(), value=value.hex(), total=total)


def execute(writer, consumer, auditor):
    rng = secrets.SystemRandom()
    choices, counts = {}, {}
    mode = None
    expected = sha256()
    with Path('journal.jsonl').open('xb') as journal:
        assignments, used = assign()
        for seq, req in enumerate(requests(), 1):
            key = req['session'], req['task'], req['version']
            if mode is None:
                mode = req['mode']
            require(req['mode'] == mode and key in assignments and req['nonce'] not in used)
            require(req['part'] == counts.get(key, 0) + 1)
            used.add(req['nonce'])
            identity = {k: req[k] for k in (*IDENTITY, 'part')}
            contract = req['operation'], req['pairs'], req['active']
            if req['part'] == 1:
                require(req['operation'] not in used)
                if req['version'] == 2:
                    require(counts.get((*key[:2], 1)) == 3)
                used.add(req['operation'])
                switch = assignments[key]
                if mode == 'shared':
                    switch = 0
                elif mode == 'mistake' and switch == 0:
                    switch = rng.choice((3, 5))
                active = req['active']
                positions = tuple(req['pairs'][1 - active if switch == code else active][column]
                                  for column, code in enumerate((3, 5)))
                choices[key] = contract, positions
            original, positions = choices[key]
            require(contract == original)
            publish(writer, seq, bytes.fromhex(req['data']))
            consume(consumer, seq, identity, positions)
            row = snapshot(auditor, seq)
            require(all(row[k] == v for k, v in identity.items()))
            expected.update(encode(row))
            fingerprints = sorted(sha256(bytes.fromhex(row[k])).hexdigest() for k in ('identifier', 'value'))
            response = encode(dict(identity, nonce=req['nonce'], seq=seq, local_ns=time.monotonic_ns(),
                                   fingerprints=fingerprints))
            counts[key] = req['part']
            journal.write(response)
            journal.flush()
            sys.stdout.buffer.write(response)
            sys.stdout.buffer.flush()
        require(counts.keys() == assignments.keys() and all(count == 3 for count in counts.values()))
    return expected.digest()


def serve():
    os.umask(0o077)
    with TemporaryDirectory(prefix='synthetic-reuse-') as folder:
        db = Path(folder) / 'reuse.sqlite3'
        uri = db.resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(str(db))) as writer:
            writer.execute('PRAGMA journal_mode=WAL')
            writer.executescript(SCHEMA)
            with closing(sqlite3.connect(str(db))) as consumer, closing(sqlite3.connect(uri, uri=True)) as auditor:
                expected = execute(writer, consumer, auditor)
            require(writer.execute('SELECT COUNT(*) FROM page_rows').fetchone()[0] == 972 * 4)
        with closing(sqlite3.connect(uri, uri=True)) as verifier:
            require(verifier.execute('SELECT COUNT(*) FROM result').fetchone()[0] == 972)
            payload = b''.join(encode(snapshot(verifier, seq)) for seq in range(1, 973))
        require(sha256(payload).digest() == expected)
        with Path('final.jsonl').open('xb') as final:
            final.write(payload)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError, OSError, sqlite3.Error, RecursionError):
        raise SystemExit(1) from None
