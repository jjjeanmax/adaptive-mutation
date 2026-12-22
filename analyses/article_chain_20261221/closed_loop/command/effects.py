"""Persist requested slots, the issued estimate and the resulting deliveries separately."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
from uuid import UUID


def encode(x):
    return (json.dumps(x, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def _check(ok):
    if not ok:
        raise ValueError('invalid effect binding, order or record')


def _uuid(x):
    return isinstance(x, str) and re.fullmatch('[0-9a-f]{32}', x) and UUID(hex=x).version == 4


def _key(who):
    _check(isinstance(who, dict) and set(who) == {'session', 'task', 'operation'})
    ids = who['session'], who['task'], who['operation']
    _check(all(map(_uuid, ids)) and len(set(ids)) == 3)
    return ids


def _slots(items):
    _check(isinstance(items, list) and 1 <= len(items) <= 2 and all(map(_uuid, items)))
    _check(len(set(items)) == len(items))
    return sorted(items)


def _frame(who, frame):
    _check(isinstance(frame, dict) and frame.get('identity') == who)
    return encode(frame)


def _deliveries(operation, digest, actual):
    _check(isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest))
    return [(operation, slot, digest) for slot in _slots(actual)]


class Sink:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        try:
            self.db.executescript("""
                PRAGMA foreign_keys=ON;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS jobs (
                    session TEXT NOT NULL, task TEXT NOT NULL, operation TEXT PRIMARY KEY NOT NULL,
                    box TEXT NOT NULL, frame BLOB);
                CREATE TABLE IF NOT EXISTS requests (
                    operation TEXT NOT NULL REFERENCES jobs(operation), slot TEXT NOT NULL,
                    PRIMARY KEY(operation,slot));
                CREATE TABLE IF NOT EXISTS deliveries (
                    operation TEXT NOT NULL REFERENCES jobs(operation), slot TEXT NOT NULL,
                    digest TEXT NOT NULL, PRIMARY KEY(operation,slot));
            """)
        except Exception:
            self.db.close()
            raise

    def open_job(self, who, box, slots):
        key = _key(who)
        _check(_uuid(box))
        planned = _slots(slots)
        try:
            with self.db as db:
                db.execute('INSERT INTO jobs VALUES(?,?,?,?,NULL)', (*key, box))
                db.executemany('INSERT INTO requests VALUES(?,?)', [(key[2], s) for s in planned])
                rows = db.execute("""
                    SELECT box,slot FROM jobs JOIN requests USING(operation)
                    WHERE session=? AND task=? AND operation=? ORDER BY slot
                """, key).fetchall()
                _check(rows == [(box, s) for s in planned])
        except sqlite3.IntegrityError as exc:
            raise ValueError('duplicate reservation') from exc
        return dict(box=rows[0][0], slots=[r[1] for r in rows])

    def seal(self, who, frame):
        key = _key(who)
        payload = _frame(who, frame)
        with self.db as db:
            changed = db.execute("""
                UPDATE jobs SET frame=? WHERE session=? AND task=? AND operation=? AND frame IS NULL
            """, (payload, *key))
            _check(changed.rowcount == 1)
            saved, = db.execute('SELECT frame FROM jobs WHERE operation=?', (key[2],)).fetchone()
            _check(saved == payload)
        return dict(sha=sha256(saved).hexdigest())

    def commit(self, who, digest, actual):
        key = _key(who)
        rows = _deliveries(key[2], digest, actual)
        with self.db as db:
            db.execute('BEGIN IMMEDIATE')
            _check(db.execute("""
                SELECT 1 FROM jobs WHERE session=? AND task=? AND operation=? AND frame IS NOT NULL
                AND NOT EXISTS (SELECT 1 FROM deliveries WHERE operation=jobs.operation)
            """, key).fetchone())
            db.executemany('INSERT INTO deliveries VALUES(?,?,?)', rows)
            saved = db.execute('SELECT * FROM deliveries WHERE operation=? ORDER BY slot',
                               (key[2],)).fetchall()
            _check(saved == rows)
        return dict(count=len(saved))

    def close(self):
        self.db.close()


def verify(path, entries):
    """Compare every stored row with the independent record in a single read-only snapshot."""
    jobs, requests, deliveries = [], [], []
    try:
        for who, box, slots, frame, digest, actual in entries:
            key = _key(who)
            _check(_uuid(box))
            jobs.append((*key, box, _frame(who, frame)))
            requests.extend((key[2], slot) for slot in _slots(slots))
            deliveries.extend(_deliveries(key[2], digest, actual))
        _check(len({r[2] for r in jobs}) == len(jobs))
        with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)) as db:
            db.execute('BEGIN')
            _check(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)])
            _check(not db.execute('PRAGMA foreign_key_check').fetchall())
            _check(db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
                   .fetchall() == [('deliveries',), ('jobs',), ('requests',)])
            _check(db.execute('SELECT * FROM jobs ORDER BY session,task,operation').fetchall()
                   == sorted(jobs))
            _check(db.execute('SELECT * FROM requests ORDER BY operation,slot').fetchall()
                   == sorted(requests))
            _check(db.execute('SELECT * FROM deliveries ORDER BY operation,slot').fetchall()
                   == sorted(deliveries))
    except (sqlite3.Error, TypeError, OSError) as exc:
        raise ValueError('invalid effect archive or entry') from exc
    return True
