"""Nonblocking observations at two local consumers, not proof of ownership.

The DB restrictions here describe an in-memory SQLite fixture. A lock may
belong to an unrelated writer and does not guarantee a later commit.
"""
import sqlite3


RULES = ('absent', 'last', 'direct', 'phase')
UNKNOWN = 7  # Either consumer, or no posting.


def occupied(connection):
    """Test write availability on an idle, dedicated zero-timeout connection."""
    if connection.in_transaction or connection.execute('PRAGMA busy_timeout').fetchone() != (0,):
        raise ValueError('requires an idle nonblocking observer')
    try:
        connection.execute('BEGIN IMMEDIATE')
    except sqlite3.OperationalError as exc:
        if exc.sqlite_errorcode & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            return True
        raise
    connection.rollback()
    return False


def target(signals):
    if len(signals) != 2 or any(s is not None and type(s) is not bool for s in signals):
        raise ValueError('two binary observations or erasures required')
    if None in signals or signals[0] == signals[1]:
        return UNKNOWN
    return 1 if signals[0] else 2


def signature(history):
    """The last observed C/L before the common suffix. No time, ID or role."""
    return next((op for op, _ in reversed(history) if op in ('C', 'L')), None)


def fit_direct(lines):
    table = {}
    for line in lines:
        history = []
        for op, code, q in line:
            if op == 'R':
                key = signature(history)
                table[key] = table.get(key, 0) | (1 << q)
            history.append((op, code))
    return table


def prepare(machine, history):
    obs = machine.start()
    for op, code in history:
        obs.begin(op)
        obs.finish(code)
    return obs


def decide(rule, signals, inputs, table):
    """Call once per pair of pre-enrolled histories before the current R."""
    if rule not in RULES or len(inputs) != 2:
        raise ValueError('invalid comparison arm or pair')
    selected = UNKNOWN if rule == 'absent' else target(signals)
    mask = 0
    for index, past in enumerate(inputs):
        if selected & (1 << index):
            if rule == 'direct':
                mask |= table.get(past, 63)
            else:
                mask |= past.begin('R')
    return selected, mask
