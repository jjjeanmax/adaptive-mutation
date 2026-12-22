"""Persist synthetic draft/applied fields and observe committed bytes from a second connection."""
from collections import defaultdict
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time


IDENTITY = ('session', 'task', 'version', 'operation')
FIELDS = {*IDENTITY, 'part', 'nonce', 'records'}
DB = 'usage.sqlite3'
UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
MAX_LINE = 1024
SESSIONS = 81
OPERATIONS = SESSIONS * 2 * 2


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic usage request')


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def encode(row):
    return (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')


def requests():
    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        require(len(line) <= MAX_LINE and line.endswith(b'\n'))
        req = json.loads(line.decode('utf-8'), object_pairs_hook=unique_fields)
        require(isinstance(req, dict) and req.keys() == FIELDS)
        for key in ('session', 'task', 'operation', 'nonce'):
            require(type(req[key]) is str and UUID4.fullmatch(req[key]))
        require(type(req['version']) is int and req['version'] in (1, 2))
        yield req


def reserve(used, value):
    require(value not in used)
    used.add(value)


def validate(req):
    part, records = req['part'], req['records']
    require(type(part) is int and part in (1, 2, 3))
    require(type(records) is list and len(records) == 2)
    source = bytes(range(192))[64 * (part - 1):64 * part]
    valid = {source[i:i + 4].hex() for row in range(0, 64, 16) for i in (row, row + 12)}
    for item in records:
        require(type(item) is dict and item.keys() == {'slot', 'draft', 'applied'})
        require(type(item['slot']) is str and UUID4.fullmatch(item['slot']))
        for name in ('draft', 'applied'):
            require(type(item[name]) is str and item[name] in valid)
    require(records[0]['slot'] != records[1]['slot'])


SCHEMA = """
CREATE TABLE records (
    seq INTEGER NOT NULL,
    position INTEGER NOT NULL CHECK(position IN (0, 1)),
    session TEXT NOT NULL,
    task TEXT NOT NULL,
    version INTEGER NOT NULL,
    operation TEXT NOT NULL,
    part INTEGER NOT NULL,
    slot TEXT NOT NULL,
    draft BLOB NOT NULL CHECK(length(draft) = 4),
    applied BLOB NOT NULL CHECK(length(applied) = 4),
    PRIMARY KEY (seq, position),
    UNIQUE (slot)
)
"""


def save(writer, seq, req):
    # The current value starts as the draft. Both changes commit atomically.
    identity = tuple(req[k] for k in IDENTITY)
    with writer:
        for pos, item in enumerate(req['records']):
            draft = bytes.fromhex(item['draft'])
            writer.execute('INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?)',
                           (seq, pos, *identity, req['part'], item['slot'], draft, draft))
        for pos, item in enumerate(req['records']):
            if item['draft'] != item['applied']:
                cursor = writer.execute('UPDATE records SET applied=? WHERE seq=? AND position=?',
                                        (bytes.fromhex(item['applied']), seq, pos))
                require(cursor.rowcount == 1)


def snapshot(reader, seq):
    rows = reader.execute(
        'SELECT session,task,version,operation,part,position,slot,draft,applied '
        'FROM records WHERE seq=? ORDER BY position', (seq,)).fetchall()
    require(len(rows) == 2 and rows[0][:5] == rows[1][:5])
    records = []
    for pos, row in enumerate(rows):
        require(row[5] == pos and type(row[7]) is bytes and type(row[8]) is bytes)
        records.append(dict(slot=row[6], draft=row[7].hex(), applied=row[8].hex()))
    return dict(zip(IDENTITY, rows[0][:4]), part=rows[0][4], records=records)


def readonly():
    return sqlite3.connect('file:usage.sqlite3?mode=ro', uri=True)


def ingest(writer, reader):
    digest = sha256()
    sessions = defaultdict(set)
    used, jobs = set(), {}
    with Path('journal.jsonl').open('xb') as journal:
        for seq, req in enumerate(requests(), 1):
            session, task, version, operation = (req[k] for k in IDENTITY)
            reserve(used, req['nonce'])
            if session not in sessions:
                require(len(sessions) < SESSIONS)
                reserve(used, session)
            if task not in sessions[session]:
                require(len(sessions[session]) < 2)
                reserve(used, task)
                sessions[session].add(task)
            key = session, task, version
            validate(req)
            for item in req['records']:
                reserve(used, item['slot'])
            if key not in jobs:
                require(req['part'] == 1)
                if version == 2:
                    first = jobs.get((session, task, 1))
                    require(first is not None and first[1] == 3)
                reserve(used, operation)
                jobs[key] = operation, 0
            prior, count = jobs[key]
            require(prior == operation and req['part'] == count + 1)
            save(writer, seq, req)
            row = snapshot(reader, seq)
            require(dict(row, nonce=req['nonce']) == req)
            jobs[key] = operation, req['part']
            digest.update(encode(row))
            row['nonce'] = req['nonce']
            wire = encode(dict(row, seq=seq, local_ns=time.monotonic_ns()))
            journal.write(wire)
            journal.flush()
            sys.stdout.buffer.write(wire)
            sys.stdout.buffer.flush()
    # With all upper bounds enforced, equality requires both versions of both tasks.
    require(len(sessions) == SESSIONS and len(jobs) == OPERATIONS)
    require(all(count == 3 for _, count in jobs.values()))
    return digest.digest()


def serve():
    os.umask(0o077)
    Path(DB).touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(DB)) as writer:
        writer.execute(SCHEMA)
        with closing(readonly()) as reader:
            expected = ingest(writer, reader)
    # Reopen after both live connections close. Only the digest crosses this boundary.
    with closing(readonly()) as reader:
        reader.execute('BEGIN')
        require(reader.execute('SELECT COUNT(*) FROM records').fetchone()[0] == OPERATIONS * 6)
        payload = b''.join(encode(snapshot(reader, seq)) for seq in range(1, OPERATIONS * 3 + 1))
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
