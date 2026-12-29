# cython: language_level=3
"""Single-producer ingress for an already decoded request, one instance per epoch.

The wire receiver and history engine remain unchanged. Admission is compiled.
A bad receipt after issuance irreversibly invalidates the epoch. There is no
retry with a different token, deadline, answer or binding.
"""
include "phase_request_record_receiver.pyx"

from phase_request_ingress import Ingress, Call


cdef inline bint valid_word(object value):
    return type(value) is str and 0 < len(value) <= 128 and not value.isspace()


cdef class LocalIngress(Receiver):
    cdef readonly object model, tickets, blocked, live, seen
    cdef public object pending
    cdef public bint broken, damaged

    def __init__(self, model, previous=0, clock=perf_counter_ns):
        Receiver.__init__(self, previous, clock)
        self.model = model
        self.tickets = {}
        self.live, self.blocked, self.seen = set(), set(), set()

    def _stop(self):
        self.broken = True
        self.tickets.clear()
        raise ValueError('invalid intake or completion')

    def register(self, job, event):
        cdef object q, token, alias, proof
        if (self.broken or self.pending is not None or job is None or
                job is not self.active or type(event) is not tuple or len(event) != 6):
            self._stop()
        q = event[1]
        if type(q) is not Call:
            self._stop()
        token, alias = q[0], q[1]
        if not valid_word(token) or not valid_word(alias) or token in self.seen:
            self._stop()
        self.seen.add(token)
        self.pending = q
        try:
            if alias in self.blocked or (self.damaged and alias not in self.live):
                self.blocked.add(alias)
                issued = self.clock()
                if type(issued) is not int or not 0 <= issued <= MAX:
                    self._stop()
                payload = WIRE.pack(b'PH01', job.serial, job.position, job.started, 63, issued)
                got, start, end, used = self.receive(job, payload)
                return issued, got, start, end, used, 63, False
            proof = self.tickets.get(alias)
            msg = self.observe(job, self.model, event, proof)
            if self.model.broken or msg[-1]:
                self._stop()
            return msg
        except Exception:
            self.broken = True
            self.tickets.clear()
            raise

    def finish(self, token, *, authorizations=None, ordinary=None):
        # Reuse the exact post-registration reconciliation and rotation rules.
        return Ingress.finish(self, token, authorizations=authorizations, ordinary=ordinary)
