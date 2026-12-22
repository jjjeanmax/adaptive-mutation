"""Receiver for the synthetic four-slot service. One writer, durable readback."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
from uuid import UUID


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def check(ok):
    if not ok:
        raise ValueError('invalid reservation, binding or fragment')


def binding(who, box):
    check(isinstance(who, dict) and set(who) == {'session', 'task', 'operation'})
    ids = who['session'], who['task'], who['operation']
    check(all(isinstance(x, str) and re.fullmatch('[0-9a-f]{32}', x) for x in (*ids, box)))
    check(len(set(ids)) == 3 and all(UUID(hex=x).version == 4 for x in ids))
    return (*ids, box)


def fragment(row, op, slot, count, previous):
    check(isinstance(row, dict) and set(row) == {'slot', 'task', 'work'})
    check(type(row['slot']) is int and row['slot'] == slot <= 4)
    task, work = row['task'], row['work']
    check(isinstance(task, dict) and isinstance(work, dict))

    def http(data, name, index):
        fields = {'status', 'value', 'elapsed', 'part' if name == 'task' else 'total'}
        check(set(data) == fields and type(data['status']) is int and data['status'] in (200, 410))
        check(type(data['elapsed']) is int and data['elapsed'] >= 0)
        expected = sha256(f'{op}/{name}/{index}'.encode()).hexdigest() if data['status'] == 200 else None
        check(data['value'] == expected)
        return expected

    http(work, 'work', slot)
    check(type(work['total']) is int and work['total'] >= work['elapsed'])
    if count == 3:
        check(task == {'status': 'done'})
    elif task == {'status': 'renewed'}:
        check(previous == 410)
    else:
        check(type(task.get('part')) is int and task['part'] == count + 1)
        return http(task, 'task', count + 1)
    return None


class Sink:
    def __init__(self, path):
        path = Path(path).resolve()
        self.writer = sqlite3.connect(path)
        self.expected = {}
        try:
            self.writer.execute('PRAGMA foreign_keys=ON')
            self.writer.execute('PRAGMA synchronous=FULL')
            self.writer.executescript("""
                CREATE TABLE IF NOT EXISTS reservations (
                    session TEXT NOT NULL, task TEXT NOT NULL,
                    operation TEXT UNIQUE NOT NULL, box TEXT PRIMARY KEY NOT NULL);
                CREATE TABLE IF NOT EXISTS receipts (
                    box TEXT NOT NULL REFERENCES reservations(box),
                    slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 4),
                    payload BLOB NOT NULL, fragment TEXT,
                    PRIMARY KEY(box,slot), UNIQUE(box,fragment));
            """)
            self.reader = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
        except Exception:
            self.writer.close()
            raise

    @staticmethod
    def _verify(db, key, rows):
        box = key[-1]
        check(db.execute('SELECT session,task,operation,box FROM reservations WHERE box=?',
                         (box,)).fetchall() == [key])
        check(db.execute('SELECT slot,payload,fragment FROM receipts WHERE box=? ORDER BY slot',
                         (box,)).fetchall() == rows)

    def reserve(self, who, box):
        key = binding(who, box)
        try:
            with self.writer as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute('INSERT INTO reservations VALUES(?,?,?,?)', key)
                self._verify(db, key, [])
        except sqlite3.IntegrityError as exc:
            raise ValueError('reservation already exists') from exc
        self._verify(self.reader, key, [])
        self.expected[key] = []
        return dict(box=box, count=0)

    def put(self, who, box, row):
        key = binding(who, box)
        check(key in self.expected)
        rows = self.expected[key]
        slot = len(rows) + 1
        count = sum(value is not None for _, _, value in rows)
        previous = json.loads(rows[-1][1])['task']['status'] if rows else None
        value = fragment(row, key[2], slot, count, previous)
        payload = encode(row)
        new = rows + [(slot, payload, value)]
        with self.writer as db:
            db.execute('BEGIN IMMEDIATE')
            self._verify(db, key, rows)
            db.execute('INSERT INTO receipts VALUES(?,?,?,?)', (box, slot, payload, value))
            self._verify(db, key, new)
        self._verify(self.reader, key, new)
        self.expected[key] = new
        count += int(value is not None)
        return dict(box=box, count=count, complete=count == 3, slot=slot,
                    work_ok=row['work']['status'] == 200, payload_sha=sha256(payload).hexdigest())

    def close(self):
        try:
            for key, rows in self.expected.items():
                self._verify(self.reader, key, rows)
        finally:
            self.reader.close()
            self.writer.close()
