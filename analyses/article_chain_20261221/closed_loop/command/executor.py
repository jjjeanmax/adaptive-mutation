"""Local command executor and read-only reconciliation for the synthetic fixture."""
import json
from pathlib import Path
import sqlite3
from uuid import UUID

import fixture


def _check(condition):
    if not condition:
        raise ValueError('invalid command, operation binding or execution record')


def _uuid(value):
    return (type(value) is str and len(value) == 32
            and UUID(hex=value).hex == value and UUID(hex=value).version == 4)


def _identity(who):
    _check(isinstance(who, dict) and set(who) == {'session', 'task', 'operation'})
    key = who['session'], who['task'], who['operation']
    _check(all(map(_uuid, key)) and len(set(key)) == 3)
    return key


def _commands(who, ids, chosen, box, kind):
    key = _identity(who)
    _check(type(ids) is list and len(ids) == 2 and all(map(_uuid, ids)))
    _check(ids[0] != ids[1] and chosen in ids and _uuid(box))
    _check(kind in ('items', 'access', 'find', 'channel', 'retain'))
    return [(*key, item, box, kind) for item in sorted(ids)]


def _encode(record):
    return json.dumps(record, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _serve(db, operation):
    # Capture the actual parent in the service adapter, with no scheduler input.
    parent, op, kind = db.execute("""
        SELECT c.command, c.operation, c.kind
        FROM commands c JOIN runs r USING(session, task, operation)
        WHERE c.command=r.queue AND r.operation=? AND r.done=0 AND r.parent IS NULL
    """, (operation,)).fetchone()
    db.execute('UPDATE runs SET parent=? WHERE operation=?', (parent, op))
    service = fixture.service_record(op, kind)
    _check(service['request']['id'] == service['reply']['id'] == op)
    db.execute('UPDATE runs SET service=? WHERE operation=?', (_encode(service), op))
    return parent, service


class Queue:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        try:
            self.db.executescript("""
                PRAGMA foreign_keys=ON;
                CREATE TABLE IF NOT EXISTS commands (
                    session TEXT NOT NULL, task TEXT NOT NULL, operation TEXT NOT NULL,
                    command TEXT NOT NULL, box TEXT NOT NULL, kind TEXT NOT NULL,
                    PRIMARY KEY(operation, command));
                CREATE TABLE IF NOT EXISTS runs (
                    session TEXT NOT NULL, task TEXT NOT NULL, operation TEXT PRIMARY KEY NOT NULL,
                    queue TEXT NOT NULL, parent TEXT, service TEXT, done INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(operation, queue) REFERENCES commands(operation, command),
                    CHECK (done IN (0,1)), CHECK (parent=queue));
                CREATE UNIQUE INDEX IF NOT EXISTS active ON runs(session, task) WHERE done=0;
            """)
        except Exception:
            self.db.close()
            raise

    def start(self, who, ids, chosen, box, kind):
        commands = _commands(who, ids, chosen, box, kind)
        try:
            with self.db as db:
                db.execute('BEGIN IMMEDIATE')
                db.executemany('INSERT INTO commands VALUES (?,?,?,?,?,?)', commands)
                session, task, op, queue, target = db.execute("""
                    SELECT session, task, operation, command, box FROM commands
                    WHERE operation=? AND command=?
                """, (who['operation'], chosen)).fetchone()
                db.execute('INSERT INTO runs(session,task,operation,queue) VALUES (?,?,?,?)',
                           (session, task, op, queue))
                parent, service = _serve(db, op)
        except sqlite3.IntegrityError as exc:
            raise ValueError('duplicate operation or active task') from exc
        return dict(box=target, queue=queue, service=service, parent=parent)

    def finish(self, who):
        with self.db as db:
            changed = db.execute("""
                UPDATE runs SET done=1 WHERE session=? AND task=? AND operation=?
                AND done=0 AND parent=queue AND service IS NOT NULL
            """, _identity(who))
            _check(changed.rowcount == 1)
        return dict(done=True)

    def close(self):
        self.db.close()


def verify(path, entries):
    """Match complete persisted rows, including inactive alternatives and finished runs."""
    commands, runs = [], []
    for who, ids, chosen, box, kind, answer in entries:
        commands.extend(_commands(who, ids, chosen, box, kind))
        _check(set(answer) == {'box', 'queue', 'service', 'parent'})
        _check(answer['box'] == box and answer['queue'] == answer['parent'] == chosen)
        runs.append((*_identity(who), chosen, chosen, _encode(answer['service']), 1))
    db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)
    try:
        db.execute('BEGIN')
        _check(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)])
        _check(not db.execute('PRAGMA foreign_key_check').fetchall())
        _check(db.execute('SELECT * FROM commands ORDER BY session,task,operation,command').fetchall()
               == sorted(commands))
        _check(db.execute('SELECT * FROM runs ORDER BY session,task,operation').fetchall()
               == sorted(runs))
    finally:
        db.close()
    return True
