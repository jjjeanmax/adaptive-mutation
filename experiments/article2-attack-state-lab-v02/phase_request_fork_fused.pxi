    # Included into the frozen Fused class by build340.py.
    cdef Line copy_line(self, Line src):
        cdef Line out = Line()
        out.at, out.service, out.token = src.at, src.service, src.token
        out.watch, out.seen, out.route = src.watch, src.seen, src.route
        out.handed, out.routed, out.read = src.handed, src.routed, src.read
        out.bound, out.catalog = src.bound, src.catalog
        out.from_open, out.prefix = src.from_open, src.prefix
        out.active, out.local_read = src.active, src.local_read
        out.incomplete = src.incomplete
        out.reads, out.order, out.length = src.reads, src.order, src.length
        out.flags = src.flags.copy()
        return out

    def fork(self):
        cdef Fused out
        cdef int j
        cdef Line row
        from phase_request_ingress import Ingress
        old = self.ingress
        if (self.disabled or type(old) is not Ingress or old.broken or
                (old.pending is None) != (self.pending is None)):
            raise ValueError("no valid pending record")
        new = Ingress(old.model.fork_state())
        new.tickets = old.tickets.copy()
        new.pending = old.pending
        new.damaged = old.damaged
        new.live = old.live.copy()
        new.blocked = old.blocked.copy()
        new.seen = old.seen.copy()
        out = Fused.__new__(Fused)
        out.ingress = new
        out.disabled = False
        for j in range(8):
            out.allowed[j] = self.allowed[j]
        out.touched = self.touched.copy()
        out.before = self.before.copy()
        out.changes = self.changes.copy()
        out.now = self.now
        out.lines = {}
        for key, row in self.lines.items():
            out.lines[key] = self.copy_line(row)
        out.pending = None if self.pending is None else self.copy_line(self.pending)
        out.incomplete = self.incomplete
        out.tied = self.tied
        out.prefix_tied = self.prefix_tied
        out.op = self.op
        return out
