"""Passive single-branch implementation of the complete view of experiment 326C.

Use only when the observation epoch starts with both lines. Same caller
contract as IntakeHistory. No authorization is based on this estimate.
"""
from time import perf_counter_ns

from phase_request_ingress import WIRE, reconcile
from phase_request_handler_history import FORWARD
from phase_request_intake_history import _Branch


class Selected:
    def __init__(self, ingress, kind_table):
        self.ingress = ingress
        self.branch = _Branch(kind_table, True)
        self.disabled = False
        self.changed = set()

    def issue(self, event, *, subtype=None):
        call = event[1]
        if subtype is not None and (call.kind != FORWARD or subtype not in ('H', 'J')):
            raise ValueError('invalid visible transfer type')
        mask = self.ingress.issue(event)
        if self.disabled:
            return mask
        notice, change = event[3:5]
        reset = notice is not None
        if change is not None and change not in self.changed:
            reset = True
            self.changed.add(change)
        refined = self.branch.issue(mask, event, reset, subtype)
        if any(stage.stopped for stage in self.branch.stages):
            self.disabled = True
            return mask
        return refined

    def register(self, sink, job, event, *, subtype=None):
        if sink.active is not job or job is None:
            raise ValueError('inactive or foreign work')
        mask = self.issue(event, subtype=subtype)
        issued = perf_counter_ns()
        payload = WIRE.pack(b'PH01', job.serial, job.position, job.started, mask, issued)
        received, begin, end, used = sink.receive(job, payload)
        return issued, received, begin, end, used, mask, False

    def finish(self, token, *, authorizations=None, ordinary=None):
        call = self.ingress.pending
        ok = self.ingress.finish(token, authorizations=authorizations, ordinary=ordinary)
        if not ok:
            self.disabled = True
        if self.disabled:
            return ok
        if ordinary is None:
            response, witness, _ = reconcile(call, authorizations)
            if witness is True:
                # The internal success marker never becomes an observed HTTP status.
                response = response._replace(status=200)
        else:
            response, witness, _ = ordinary
        self.branch.close(response, witness)
        self.disabled = any(stage.stopped for stage in self.branch.stages)
        return ok
