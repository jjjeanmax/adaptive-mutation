"""Passive observation of a generation-scoped durable scheduler.

The scheduler must retain every admitted item, seal external admission
irreversibly and atomically admit continuations before acknowledging a parent.
An observation can retire an old estimate, never certify a phase or success.
Use a dedicated read connection to the authoritative committed database.
"""
import sqlite3
from time import perf_counter_ns
from typing import NamedTuple

from phase_task_last_writer import Generation, Signal


class Snapshot(NamedTuple):
    task: Generation
    observed: int
    sealed: int
    total: int
    acknowledged: int


def _generation(task):
    return type(task) is Generation and all(
        type(i) is int and 0 <= i < 2**63 for i in task
    )


def observe(connection, task, *, clock=perf_counter_ns):
    """One coherent read. An unreadable or ambiguous snapshot proves nothing."""
    if not _generation(task):
        raise ValueError("invalid generation")
    try:
        if connection.in_transaction or connection.execute(
                "PRAGMA read_uncommitted").fetchone()[0] != 0:
            return None
        rows = connection.execute("""
            SELECT g.sealed, COUNT(i.rowid),
                   COUNT(CASE WHEN i.state='acknowledged' THEN 1 END)
            FROM generations g LEFT JOIN items i
                USING (session, line, version)
            WHERE g.session=? AND g.line=? AND g.version=?
            GROUP BY g.rowid
        """, task).fetchall()
    except sqlite3.Error:
        return None
    if len(rows) != 1:
        return None
    return Snapshot(task, clock(), *rows[0])


def retirement(snapshot, *, complete):
    """Completeness is an independent deployment assumption, not a phase label."""
    if complete is not True or type(snapshot) is not Snapshot:
        return None
    if not _generation(snapshot.task) or any(type(i) is not int for i in snapshot[1:]):
        return None
    if (snapshot.observed < 0 or snapshot.sealed != 1
            or snapshot.total <= 0 or snapshot.total != snapshot.acknowledged):
        return None
    return Signal(snapshot.task, snapshot.observed)
