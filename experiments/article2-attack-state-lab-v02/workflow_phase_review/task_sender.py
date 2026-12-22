"""Passive attribution of a request and its downstream use on a shared channel.

An enrolled collector resolves the kernel's immediate sender at each message
to a non-reusable process instance, in one namespace and clock. No approval,
phase label, program identity or final business outcome is inferred here.
"""
from collections import Counter
from dataclasses import dataclass

from .evaluate import natural


@dataclass(frozen=True)
class Message:
    transaction: str
    step: str
    instance: str
    received_ns: int


def _name(x):
    return isinstance(x, str) and bool(x.strip())


def bind(transactions, registered, messages, tick):
    """Return a binding status on every transaction. Only strict prefixes count.

    registered maps instance -> task within one execution cohort, one active
    transaction per task. A single receipt per step is required. The same
    sender can issue a request and also continue a peer's different request.
    A positive match is for the same transaction, never just the same channel.
    """
    txs = tuple(transactions)
    if not natural(tick) or len(set(txs)) != len(txs) or not all(map(_name, txs)):
        raise ValueError('invalid tick or transaction registry')
    if (not registered or not all(map(_name, registered))
            or not all(map(_name, registered.values()))
            or len(set(registered.values())) != len(registered)):
        return dict.fromkeys(txs, (None, 'ambiguous_roster'))
    receipts = {tx: {} for tx in txs}
    invalid = set()
    for msg in messages:
        if not natural(msg.received_ns):
            return dict.fromkeys(txs, (None, 'invalid_time'))
        if msg.received_ns >= tick:
            continue
        tx = msg.transaction
        if not _name(tx) or tx not in receipts:
            return dict.fromkeys(txs, (None, 'foreign_transaction'))
        steps = receipts[tx]
        if (msg.step not in ('read', 'use') or msg.step in steps
                or not _name(msg.instance) or msg.instance not in registered):
            invalid.add(tx)
            continue
        steps[msg.step] = msg

    counts = Counter(d['read'].instance for d in receipts.values() if 'read' in d)
    out = {}
    for tx, steps in receipts.items():
        first, last = steps.get('read'), steps.get('use')
        if tx in invalid:
            status = 'conflict'
        elif not first or not last:
            status = 'incomplete'
        elif counts[first.instance] != 1 or first.received_ns >= last.received_ns:
            status = 'conflict'
        elif first.instance != last.instance:
            status = 'different_sender'
        else:
            out[tx] = (registered[first.instance], 'same_sender')
            continue
        out[tx] = (None, status)
    return out
