"""Passive per-transaction cross-check for one concurrent process cohort.

D observes dispatch, R observes process creation and K observes the task-specific
start channel. All are reports, not votes. They may share a common error.
This layer can withhold an attribution, never create a phase or authorize work.
"""
from dataclasses import dataclass

from .evaluate import names, natural, require
from .relation import PHASES
from .task_sender import Message, bind


@dataclass(frozen=True)
class Link:
    task: str | None
    status: str
    expires: int | None = None

    def restrict(self, task, phases, at):
        """Apply only to a candidate for this transaction in the same cut."""
        if (self.task is None or self.task != task or not natural(at)
                or self.expires is None or at >= self.expires):
            return list(PHASES)
        return list(phases)


def links(scope, transactions, tasks, entries, tick, age, *, sources='DRK'):
    """One clock, one request per worker and one expected continuation per request.

    Entries are already authenticated by the collector. D maps transactions,
    R and K map non-reusable process instances. Times are receiver times in ns.
    Reduced profiles are controls for attribution experiments only.
    """
    txs, roster = list(transactions), list(tasks)
    require(names(txs) and names(roster) and len(txs) == len(roster) > 0
            and isinstance(scope, (tuple, list)) and len(scope) == 5
            and all(type(v) is str and v.strip() for v in scope)
            and natural(tick) and natural(age) and age > 0
            and sources in ('D', 'R', 'K', 'RK', 'DRK'), 'invalid enrollment contract')

    def unknown(reason):
        return dict.fromkeys(txs, Link(None, reason))

    tables = {s: {} for s in sources}
    messages = []
    earliest = tick
    for row in entries:
        if not isinstance(row, dict) or not natural(row.get('at')):
            return unknown('invalid_envelope')
        at = row['at']
        if at >= tick:
            continue
        if list(scope) != row.get('scope') or row.get('source') not in ('D', 'R', 'K', 'wire'):
            return unknown('foreign_enrollment')
        s = row['source']
        if s == 'wire':
            if (set(row) != {'source', 'scope', 'at', 'tx', 'instance', 'step'}
                    or row['tx'] not in txs or row['step'] not in ('read', 'use')
                    or not names([row['instance']])):
                return unknown('invalid_sender')
            messages.append(Message(row['tx'], row['step'], row['instance'], at))
        elif s in tables:
            if (set(row) != {'source', 'scope', 'at', 'key', 'task'}
                    or not names([row['key']]) or row['task'] not in roster
                    or row['key'] in tables[s] or (s == 'D' and row['key'] not in txs)):
                return unknown('conflicting_enrollment')
            tables[s][row['key']] = row['task'], at
        else:
            continue
        earliest = min(earliest, at)
    # First compare the two wire senders, independently of any task table.
    observed = {m.instance: m.instance for m in messages}
    continuity = bind(txs, observed, messages, tick) if messages else {}
    starts = {m.transaction: m.received_ns for m in messages if m.step == 'read'}
    expires = earliest + age
    status = None
    for table in tables.values():
        values = [t for t, _ in table.values()]
        if not names(values):
            return unknown('conflicting_enrollment')
        if set(values) != set(roster):
            status = 'incomplete_enrollment'
    if tick >= expires:
        status = 'expired_enrollment'
    out = {}
    for tx in txs:
        instance, reason = continuity.get(tx, (None, 'incomplete'))
        if instance is None:
            out[tx] = Link(None, reason)
            continue
        if status:
            out[tx] = Link(None, status)
            continue
        records = [table.get(tx if s == 'D' else instance) for s, table in tables.items()]
        if any(r is None for r in records):
            out[tx] = Link(None, 'unknown_instance')
        elif any(at >= starts[tx] for _, at in records):
            out[tx] = Link(None, 'registration_after_start')
        elif len({t for t, _ in records}) != 1:
            out[tx] = Link(None, 'disputed_enrollment')
        else:
            out[tx] = Link(records[0][0], 'consistent_sender', expires)
    return out
