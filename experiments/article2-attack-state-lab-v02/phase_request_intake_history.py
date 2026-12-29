"""Passive two-line alternative to raw intake masks (study 326C).

One bounded trusted Ingress and two serial lines, unique receipts and tokens.
Return before observing the outcome. Auth is consumed only in finish().
No phase output authorizes action. No timers or thread safety in this adapter.
"""
from typing import NamedTuple

from phase_request_ingress import reconcile, ALL
from phase_request_handler_history import FORWARD
from phase_request_kind_check import KindCheck
from phase_request_line_history import LineHistory
from phase_request_opening_order import OpeningOrder
from phase_request_prefix_evidence import PrefixEvidence


class Answers(NamedTuple):
    base: int
    complete: int
    unknown: int
    merged: int
    union: int


class _Branch:
    def __init__(self, table, complete):
        self.kind = KindCheck(table)
        self.order = OpeningOrder()
        self.line = LineHistory(complete_start=complete)
        self.prefix = PrefixEvidence()
        self.stages = (self.kind, self.order, self.line, self.prefix)

    def issue(self, mask, event, changed, subtype):
        at, call, receipts = event[:3]
        context = dict(changed=changed, subtype=subtype)
        first = self.kind.issue(mask, at, call, receipts, **context)
        second = self.order.issue(first, at, call, receipts, **context).wide_second
        third = self.line.issue(second, at, call, receipts, **context)[-1]
        widened = self.prefix.issue(third, at, call, receipts, changed=changed).widen
        return ALL if mask == ALL else widened

    def close(self, result, witness):
        for stage in self.stages:
            stage.close(result, witness, verified=witness is not None)


class IntakeHistory:
    """Compare predeclared views on one base stream without feeding predictions back."""

    def __init__(self, ingress, kind_table):
        self.ingress = ingress
        self.branches = (_Branch(kind_table, True), _Branch(kind_table, False),
                         _Branch(kind_table, True))
        self.changed = set()
        self.disabled = False

    def _failed(self):
        return any(stage.stopped for branch in self.branches for stage in branch.stages)

    def issue(self, event, *, subtype=None):
        call = event[1]
        if subtype is not None and (call.kind != FORWARD or subtype not in ('H', 'J')):
            raise ValueError('invalid visible transfer type')
        base = self.ingress.issue(event)
        fallback = Answers(*(base,)*5)
        if self.disabled:
            return fallback
        notice, change = event[3:5]
        reset = notice is not None
        if change is not None and change not in self.changed:
            reset = True
            self.changed.add(change)
        full, partial, merged = (
            branch.issue(base, event, reset, subtype if i != 2 else None)
            for i, branch in enumerate(self.branches))
        if self._failed():
            self.disabled = True
            return fallback
        return Answers(base, full, partial, merged, base | full)

    def finish(self, token, *, authorizations=None, ordinary=None):
        call = self.ingress.pending
        ok = self.ingress.finish(token, authorizations=authorizations, ordinary=ordinary)
        if not ok:
            # One unbound result breaks continuity. Never guess its new key.
            self.disabled = True
        if self.disabled:
            return ok
        if ordinary is None:
            result, witness, _ = reconcile(call, authorizations)
            # The older history encodes a confirmed successful transition by
            # 200. This is a private success marker, never an observed HTTP
            # response. There is no equivalent evidence for an HTTP 401.
            if witness is True:
                result = result._replace(status=200)
        else:
            result, witness, _ = ordinary
        for branch in self.branches:
            branch.close(result, witness)
        self.disabled = self._failed()
        return ok
