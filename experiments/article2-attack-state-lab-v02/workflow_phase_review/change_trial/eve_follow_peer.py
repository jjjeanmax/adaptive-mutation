"""Synthetic follow-up lookup or storage. No network or external inputs."""
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4


IDENTITY = ('session', 'task', 'operation', 'version', 'part')
FIELDS = {*IDENTITY, 'nonce', 'data'}
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
FILE = bytes(range(192))
MAX_LINE = 1024


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic follow-up')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def fresh(used):
    value = uuid4().hex
    require(value not in used)
    used.add(value)
    return value


def assign():
    """Seal the role permutation on this guest before accepting any pages."""
    truth = Path('truth.jsonl')
    public, assignments = [], {}
    labels = list(product((0, 1, 3, 5), repeat=4))
    rng = secrets.SystemRandom()
    rng.shuffle(labels)
    used = set()
    with truth.open('xb') as stream:
        for bits in labels:
            session = fresh(used)
            tasks = [fresh(used), fresh(used)]
            job = dict(session=session, tasks=tasks, resource='file')
            stream.write(encode(dict(job, bits=[v if v>=3 else 0 for v in bits])))
            public.append(encode(job))
            for pos, role in enumerate(bits):
                k = session, tasks[pos % 2], 1 + pos // 2
                assignments[k] = 3 if role in (0,3) else 5
        stream.flush()
        os.fsync(stream.fileno())
    require(len(used) == 768 and len(assignments) == 1024)
    pin = sha256(truth.read_bytes()).hexdigest()
    sys.stdout.buffer.writelines(public)
    sys.stdout.buffer.write(encode(dict(truth_sha256=pin)))
    sys.stdout.buffer.flush()
    return assignments, used


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(type(req) is dict and req.keys() == FIELDS)
        for k in ('session', 'task', 'operation', 'nonce'):
            require(type(req[k]) is str and UUID4.fullmatch(req[k]))
        require(type(req['version']) is int and req['version'] in (1, 2))
        part = req['part']
        require(type(part) is int and part in (1, 2, 3))
        require(req['data'] == FILE[64*(part-1):64*part].hex())
        yield req


SCHEMA = """
CREATE TABLE pages (
    seq INTEGER PRIMARY KEY,
    session TEXT NOT NULL, task TEXT NOT NULL, operation TEXT NOT NULL,
    version INTEGER NOT NULL, part INTEGER NOT NULL,
    data BLOB NOT NULL CHECK(length(data)=64),
    UNIQUE (session, task, version, part),
    UNIQUE (operation, part)
);
CREATE TABLE directory (lookup_key BLOB PRIMARY KEY, entry_id TEXT NOT NULL UNIQUE);
CREATE TABLE searches (
    seq INTEGER PRIMARY KEY REFERENCES pages(seq),
    query_key BLOB NOT NULL, hit TEXT NOT NULL REFERENCES directory(entry_id)
);
CREATE TABLE objects (
    seq INTEGER PRIMARY KEY REFERENCES pages(seq),
    object_id TEXT NOT NULL UNIQUE, body BLOB NOT NULL CHECK(length(body)=4)
);
"""


def publish(writer, seq, identity, raw):
    with writer:
        writer.execute('INSERT INTO pages VALUES (?,?,?,?,?,?,?)',
                       (seq, *(identity[k] for k in IDENTITY), raw))


def consume(consumer, seq, action, used):
    """Source the query or object bytes only from the committed input page."""
    with consumer:
        if action == 3:
            cursor = consumer.execute(
                'INSERT INTO searches SELECT p.seq, substr(p.data,1,4), d.entry_id '
                'FROM pages p JOIN directory d ON d.lookup_key=substr(p.data,1,4) WHERE p.seq=?',
                (seq,))
        else:
            require(action == 5)
            cursor = consumer.execute(
                'INSERT INTO objects SELECT seq, ?, substr(data,13,4) FROM pages WHERE seq=?',
                (fresh(used), seq))
        require(cursor.rowcount == 1)


def snapshot(auditor, seq):
    """Read the recorded outcome, without the hidden choice or caller input."""
    row = auditor.execute(
        'SELECT p.session,p.task,p.operation,p.version,p.part,s.query_key,s.hit,o.body,o.object_id '
        'FROM pages p LEFT JOIN searches s ON s.seq=p.seq LEFT JOIN objects o ON o.seq=p.seq '
        'WHERE p.seq=?', (seq,)).fetchone()
    require(row is not None)
    query, hit, body, oid = row[5:]
    if query is not None:
        require(type(query) is bytes and len(query) == 4 and hit and body is None and oid is None)
    else:
        require(type(body) is bytes and len(body) == 4 and oid and hit is None)
    return dict(zip(IDENTITY, row[:5]), seq=seq,
                query_key=query.hex() if query is not None else None, matches=[hit] if hit else None,
                stored_bytes=body.hex() if body is not None else None, object_id=oid)


def digest(value):
    return sha256(bytes.fromhex(value)).hexdigest() if value is not None else None


def execute(writer, consumer, auditor):
    operations, counts = {}, {}
    expected = sha256()
    with Path('journal.jsonl').open('xb') as journal:
        choices, used = assign()
        with writer:
            writer.executemany('INSERT INTO directory VALUES (?,?)',
                               [(FILE[i:i+4], fresh(used)) for i in range(0, 192, 64)])
        for seq, req in enumerate(requests(), 1):
            key = req['session'], req['task'], req['version']
            require(key in choices and req['nonce'] not in used)
            require(req['part'] == counts.get(key, 0) + 1)
            used.add(req['nonce'])
            if req['part'] == 1:
                require(req['operation'] not in used)
                if req['version'] == 2:
                    require(counts.get((*key[:2], 1)) == 3)
                used.add(req['operation'])
                operations[key] = req['operation']
            require(operations[key] == req['operation'])
            identity = {k: req[k] for k in IDENTITY}
            publish(writer, seq, identity, bytes.fromhex(req['data']))
            consume(consumer, seq, choices[key], used)
            row = snapshot(auditor, seq)
            require(all(row[k] == v for k, v in identity.items()))
            expected.update(encode(row))
            response = encode(dict(identity, nonce=req['nonce'], seq=seq, local_ns=time.monotonic_ns(),
                                   query_digest=digest(row['query_key']), matches=row['matches'],
                                   stored_digest=digest(row['stored_bytes']), object_id=row['object_id']))
            counts[key] = req['part']
            journal.write(response)
            journal.flush()
            sys.stdout.buffer.write(response)
            sys.stdout.buffer.flush()
        require(counts.keys() == choices.keys() and all(count == 3 for count in counts.values()))
    return expected.digest()


def serve():
    os.umask(0o077)
    with TemporaryDirectory(prefix='synthetic-follow-') as folder:
        db = Path(folder) / 'follow.sqlite3'
        uri = db.resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(str(db))) as writer:
            writer.execute('PRAGMA journal_mode=WAL')
            writer.executescript(SCHEMA)
            with closing(sqlite3.connect(str(db))) as consumer, closing(sqlite3.connect(uri, uri=True)) as auditor:
                consumer.execute('PRAGMA foreign_keys=ON')
                expected = execute(writer, consumer, auditor)
        with closing(sqlite3.connect(uri, uri=True)) as verifier:
            require(verifier.execute('SELECT COUNT(*) FROM pages').fetchone()[0] == 3072)
            payload = b''.join(encode(snapshot(verifier, seq)) for seq in range(1, 3073))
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
