"""Passive numerical recipient. Track committed dependencies without app counters.

Fixed trusted SQLite schema and serialized adapter. The protected membership
table, its triggers, history and one-use counters share a transaction domain.
No history pruning, independent replacement of the database or untrusted
writers. The caller must take a snapshot before forecasting on that basis.
No authority is derived from a phase mask or the receipt returned here.
"""
from dataclasses import dataclass
import sqlite3
from time import perf_counter_ns
from typing import NamedTuple

from phase_request_task_intake import UNKNOWN
from phase_request_two_lines import GAP


SCHEMA = """
CREATE TABLE assignment (
    id INTEGER PRIMARY KEY, target INTEGER NOT NULL, plan INTEGER NOT NULL,
    version INTEGER NOT NULL, active INTEGER NOT NULL
) STRICT;
CREATE TABLE changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, item INTEGER NOT NULL) STRICT;
CREATE INDEX changes_by_item ON changes(item,seq);
CREATE TRIGGER opens AFTER INSERT ON assignment BEGIN
    INSERT INTO changes(item) VALUES(new.id);
END;
CREATE TRIGGER closes AFTER DELETE ON assignment BEGIN
    INSERT INTO changes(item) VALUES(old.id);
END;
CREATE TRIGGER edits AFTER UPDATE ON assignment BEGIN
    INSERT INTO changes(item) VALUES(old.id);
    INSERT INTO changes(item) SELECT new.id WHERE new.id!=old.id;
END;
CREATE TABLE accounted (
    session INTEGER, task INTEGER, attempt INTEGER, request INTEGER,
    shared INTEGER, mask INTEGER NOT NULL, fixed INTEGER NOT NULL,
    PRIMARY KEY(session,task,attempt,request)
) STRICT;
"""

LOOKUP = """
SELECT id,target,plan,version,active,
 (SELECT max(seq) FROM changes WHERE item=assignment.id)
 FROM assignment WHERE id IN (?,?) ORDER BY id
"""


class Key(NamedTuple):
    session: int
    task: int
    attempt: int
    request: int
    shared: int


@dataclass(frozen=True, slots=True, eq=False)
class Ticket:
    key: Key
    initial: tuple
    global_seq: int
    start: int
    until: int


class Receipt(NamedTuple):
    same: bool
    global_same: bool
    current: bool
    stored: bool
    pair: tuple
    checked: int
    used: int
    done: int


def valid_key(key):
    return (type(key) is Key and all(type(v) is int and 0<v<2**63 for v in key)
            and key.task!=key.shared)


def valid_pair(pair):
    return (type(pair) is tuple and len(pair)==2
            and all(type(v) is int and 0<v<64 for v in pair))


def _snapshot(db,key):
    records = tuple(db.execute(LOOKUP,(key.task,key.shared)))
    last = db.execute('SELECT max(seq) FROM changes').fetchone()[0]
    if (len(records)!=2 or not all(row[4]==1 and type(row[5]) is int for row in records)
            or type(last) is not int):
        return (),0
    return records,last


FAILED = Receipt(False,False,False,False,UNKNOWN,0,0,0)


class Store:
    """One serialized owner. Never waits for a busy database. IDs are local."""
    def __init__(self,db,*,clock=perf_counter_ns):
        if (type(db) is not sqlite3.Connection or db.in_transaction
                or db.isolation_level is not None):
            raise ValueError('expected an idle dedicated autocommit connection')
        self._db = db
        db.execute('PRAGMA busy_timeout=0')
        self._clock = clock
        self._pending = {}
        self._seen = set()
        self._last = -1
        self._invalid = False

    def _now(self):
        stamp = self._clock()
        if self._invalid or type(stamp) is not int or stamp<self._last or not 0<=stamp<2**63:
            self._invalid = True
            return -1
        self._last = stamp
        return stamp

    def begin(self,key,remaining=GAP):
        if (not valid_key(key) or type(remaining) is not int or
                not 0<remaining<=GAP or key[:4] in self._seen):
            return None
        start = self._now()
        if start<0:
            return None
        self._seen.add(key[:4])
        db = self._db
        try:
            if db.in_transaction:
                return None
            db.execute('BEGIN')
            try:
                rows,seq = _snapshot(db,key)
            finally:
                db.rollback()
        except sqlite3.Error:
            return None
        if not rows:
            return None
        item = Ticket(key,rows,seq,start,start+remaining)
        self._pending[key] = item
        return item

    def issue(self,ticket,key,pair):
        """Freeze both masks once, before the recipient begins processing."""
        if (type(ticket) is not Ticket or not valid_key(key)
                or ticket.key!=key or self._pending.get(key) is not ticket
                or not valid_pair(pair)):
            return False
        issued = self._now()
        if not ticket.start<issued<ticket.until:
            del self._pending[key]
            return False
        self._pending[key] = (ticket,pair,issued)
        return True

    def consume(self,ticket,key):
        """Under a writer reservation validate and record at most one answer.

        A commit returning after expiry is not a timely answer even if the
        counter was recorded while valid. Verify the separate done timestamp.
        """
        if type(ticket) is not Ticket or not valid_key(key) or ticket.key!=key:
            return FAILED
        item = self._pending.get(key)
        if type(item) is not tuple or item[0] is not ticket:
            return FAILED
        del self._pending[key]
        _,pair,issued = item
        db = self._db
        try:
            if db.in_transaction:
                return FAILED
            db.execute('BEGIN IMMEDIATE')
            try:
                rows,seq = _snapshot(db,key)
                same = bool(rows and tuple(r[:5] for r in rows)==
                            tuple(r[:5] for r in ticket.initial))
                wide = bool(rows and seq==ticket.global_seq)
                current = rows==ticket.initial
                checked = self._now()
                used = self._now()
                if not issued<checked<=used<ticket.until:
                    return FAILED
                values = pair if current else UNKNOWN
                db.execute('INSERT INTO accounted VALUES(?,?,?,?,?,?,?)',(*key,*values))
                if not used<=self._now()<ticket.until:
                    return FAILED
                db.commit()
                # Once committed, a broken clock cannot undo a stored value.
                # A negative done explicitly invalidates the timing observation.
                done = self._now()
                return Receipt(same,wide,current,True,values,checked,used,done)
            finally:
                if db.in_transaction:
                    db.rollback()
        except sqlite3.Error:
            return FAILED
