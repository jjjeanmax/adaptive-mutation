"""Passive per-attempt memory. IDs partition histories, never enter the classifier.

Only the caller can establish the independence of the assignment, intake and
completion ledgers. Apply a whole timestamp group before closing any member.
"""
from phase_request_direct import DirectHistory, adjusted
from phase_request_handler_history import COUNT, FORWARD
from phase_request_opening_scope import outcome
from phase_request_opening_line import Retained
from phase_request_relative_span import update
from phase_request_two_lines import DEPTH, GAP, METHOD
from phase_request_task_intake import UNKNOWN


class AttemptHistory:
    """One already verified attempt. Discard rather than restore on replacement."""
    def __init__(self, model):
        self.engine = DirectHistory(model)
        self.kept = Retained()
        self.last = -1
        self.past = ()
        self.run = None
        self.transfer = False
        self.interrupted = False

    def interrupt(self):
        if self.run is not None:
            self.interrupted = True
            self.run = (*self.run[:4], 0)

    def estimate(self, at, requests, change):
        if not requests or at <= self.last:
            raise ValueError('non-increasing attempt clock or empty group')
        if self.last < 0 or at-self.last > GAP:
            # Empty histories do not imply q0, even with two valid sources.
            return (UNKNOWN,)*len(requests)
        same = len({q.method for q in requests}) == 1
        run = update(self.run, requests[0].method, at) if same else None
        if run and self.interrupted:
            run = (*run[:4], 0)
        transfer = len(requests)==1 and self.transfer
        return tuple(adjusted(self.engine._infer(q, self.past, run, transfer),
                              q, at, 0, self.kept, change) for q in requests)

    def close(self, at, rows):
        """rows are verified service observations in ledger order, for one attempt."""
        if not rows or at <= self.last:
            raise ValueError('non-increasing attempt clock or empty close')
        same = len({q.method for q, _, _ in rows}) == 1
        if self.last < 0 or at-self.last > GAP:
            self.past = ()
            self.run = None
            self.interrupted = False
        previous = self.run
        self.run = update(previous, rows[0][0].method, at) if same else None
        if self.interrupted:
            if self.run is None or previous is None:
                self.interrupted = False
            elif self.run[0] != previous[0]:
                self.run = (*self.run[:4], 0)
                self.interrupted = False
        self.transfer = False
        closed = []
        for q, result, witness in rows:
            status = result.status
            code = 0 if status is None else 1 if 200 <= status < 300 else 2
            record = METHOD[q.method], code, q.service*COUNT + q.kind
            self.past = (*self.past, record)[-DEPTH:]
            self.transfer = (len(rows)==1 and q.method=='POST' and q.kind==FORWARD
                             and code==1 and result.joined)
            rotated = q.before != result.after
            event = outcome(q.method, q.kind, status, witness=witness, rotated=rotated)
            closed.append((0,q.method,q.service,event,q.kind,witness,rotated,status))
        self.kept.close_checked(at, tuple(closed))
        self.last = at
