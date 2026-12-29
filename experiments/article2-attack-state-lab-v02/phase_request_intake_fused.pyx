# cython: language_level=3
"""Passive complete-start history of 326T, one pass for two serial lines.

The trusted Ingress still owns token uniqueness, admission and rotation.
Only already closed requests may have receipts. A missing decision at
the authorization feed disables refinement for the rest of the epoch.
No label, feedback from the chosen phase, or authorization of actions.
"""
from time import perf_counter_ns
from phase_request_arrival import Call, Result, Seen
from phase_request_ingress import WIRE, reconcile
from phase_request_two_lines import GAP as timeout, DEPTH as depth

if (Call._fields != ('token','before','method','service','kind') or
        Result._fields != ('token','after','status','joined') or
        Seen._fields != ('token','after','stamp') or
        depth != 48 or timeout != 250000000):
    raise ImportError('incompatible request schema')

cdef enum:
    GAP = 250000000
    DEPTH = 48
    ALL = 63
    UNKNOWN = 0
    DESCRIBE = 1
    CATALOG = 2
    OPEN = 3
    HANDOFF = 4
    REMOTE = 5
    OTHER = 6
    JOIN = 7
    READ_DENIED = 1
    OTHER_DENIED = 2
    MISSING = 8

cdef inline bint word(object value):
    return type(value) is str and 0 < len(value) <= 128 and not value.isspace()


cdef class Line:
    cdef object at, service, token
    cdef bint watch, seen, route, handed, routed, read, bound
    cdef bint catalog, from_open, prefix, active, local_read
    cdef bint incomplete
    cdef int reads, order, length
    cdef dict flags

    def __cinit__(self):
        self.at = -1
        self.flags = {}


cdef class Fused:
    cdef readonly object ingress
    cdef readonly bint disabled
    cdef int allowed[8]
    cdef set touched, before, changes
    cdef object now
    cdef dict lines
    cdef Line pending
    cdef bint incomplete, tied, prefix_tied
    cdef int op

    def __init__(self, ingress, kind_table):
        self.ingress = ingress
        self.lines = {}
        self.touched, self.before, self.changes = set(), set(), set()
        self.now = -1
        self.allowed[0] = ALL
        for code, name in enumerate('DCOHRXJ',1):
            v = kind_table[name][0]
            if type(v) is not int or not 1 <= v <= ALL:
                raise ValueError('invalid phase support')
            self.allowed[code] = v

    cdef int fallback(self, int mask):
        self.disabled = True
        self.lines.clear()
        self.pending = None
        return mask

    cdef bint receipts(self, tuple incoming, object at) except -1:
        cdef Line state
        cdef object ack, lane
        for ack in incoming:
            if (type(ack) is not Seen or not word(ack[0]) or not word(ack[1])
                    or type(ack[2]) is not int or not 0 <= ack[2] < at):
                return False
            for lane, state in self.lines.items():
                if state.watch and state.token == ack[0]:
                    if state.seen or lane != ack[1] or ack[2] < state.at:
                        return False
                    state.seen = True
        return True

    cdef int predict(self, tuple event, object subtype) except -1:
        cdef object at, q, receipts, notice, change, key, service, alias
        cdef int mask, raw, op, kind
        cdef Line s
        cdef bint reset, fresh, same, linked, read, prev, valid, partial, is_post
        at,q,receipts,notice,change,_ = event
        if subtype is not None and (q.kind != HANDOFF or subtype not in ('H','J')):
            raise ValueError('invalid visible transfer type')
        base = self.ingress.issue(event)
        if type(base) is not int or not 1 <= base <= ALL:
            raise ValueError('invalid phase mask')
        mask = base
        if self.disabled:
            return mask
        reset = notice is not None
        if change is not None and change not in self.changes:
            self.changes.add(change)
            reset = True
        if (type(at) is not int or at < 0 or at < self.now or type(q) is not Call
                or type(receipts) is not tuple or type(q[3]) is not int or q[3] < 0
                or type(q[4]) is not int or not 0 <= q[4] <= 6 or q[2] not in ('GET','POST')
                or (at == self.now and (reset or receipts))):
            return self.fallback(mask)
        if at != self.now:
            self.touched.clear()
            self.before.clear()
        self.now = at
        if reset:
            self.lines.clear()
            self.incomplete = True
        if receipts and not self.receipts(receipts, at):
            return self.fallback(mask)
        key, service, kind = q[1], q[3], q[4]
        self.tied = key in self.touched
        self.prefix_tied = key in self.before
        self.touched.add(key)
        self.before.add(key)
        s = self.lines.pop(key,None)
        if s is None:
            s = Line()
            s.incomplete = self.incomplete
        self.pending = s
        same = s.seen and s.service == service and s.at < at
        fresh = s.at < at <= s.at + GAP
        if self.tied or (s.length and not fresh):
            s.incomplete = True
            s.flags.clear()
            s.length = 0
        valid = same and fresh and not self.tied
        is_post = q[2] == 'POST'
        read = kind == CATALOG and not is_post
        # The first read after a confirmed opening has no age bound for
        # ConfirmedCatalog. AccessRoute and PrefixEvidence always have one.
        prev = (s.catalog and read and same and not self.tied and
                (fresh or not s.reads))
        if not prev:
            s.from_open = False
            s.reads = 0
        if not valid:
            s.route = s.bound = False
            s.order = 0
        if not (same and fresh and not self.prefix_tied):
            s.prefix = s.active = False
        raw = kind
        if kind == HANDOFF:
            raw = HANDOFF if subtype == 'H' else JOIN if subtype == 'J' else UNKNOWN
        op = raw if ((raw in (OPEN,HANDOFF,JOIN)) == is_post) else UNKNOWN
        self.op = op
        if mask == ALL:
            return ALL
        # Same order of refinements as the four reference stages.
        if mask == 2 and s.from_open and s.reads >= 2:
            mask |= 9
        if not (<int>base & self.allowed[raw]):
            mask |= self.allowed[raw]
        if mask == 2 and op == CATALOG and s.from_open and s.reads and fresh:
            mask |= 9
        linked = s.route and s.routed and (
            (s.order == 3 and not s.read and op in (CATALOG,HANDOFF,JOIN,REMOTE)) or
            (s.order == 4 and s.read and op == CATALOG))
        if linked:
            mask |= 1
        # No 401 can be inferred from a refusal to rotate a key in this
        # contract. Only C and X refusals with a known status are admissible.
        if s.bound and mask != ALL and op in (CATALOG,HANDOFF,JOIN,REMOTE):
            mask = 1
        if mask == 2 and read and s.prefix and s.local_read and not s.active:
            mask |= 9
        return mask

    def issue(self, event, *, subtype=None):
        return self.predict(event, subtype)

    def register(self, sink, job, event, *, subtype=None):
        if sink.active is not job or job is None:
            raise ValueError('inactive or foreign work')
        mask = self.predict(event, subtype)
        issued = perf_counter_ns()
        payload = WIRE.pack(b'PH01', job.serial, job.position, job.started, mask, issued)
        received, begin, end, used = sink.receive(job, payload)
        return issued, received, begin, end, used, mask, False

    cdef void close(self, object q, object after, object status, bint joined,
                    bint granted, bint auth) except *:
        cdef Line s = self.pending
        cdef bint rotated = after != q[1]
        cdef bint success = granted or (type(status) is int and status == 200)
        cdef bint opened, route, raised, local_read, catalog, carried, transferred, complete
        cdef int kind = q[4]
        cdef int op = self.op
        cdef int flags, denial = 0
        cdef object service = q[3]
        self.pending = None
        if (not word(after) or after in self.lines or len(self.lines) >= 2
                or (rotated and after in self.touched)):
            self.fallback(ALL)
            return
        self.touched.add(after)
        opened = granted and op == OPEN and not self.tied and rotated
        route = (s.route and not self.tied and success and not auth and
                 op in (DESCRIBE,CATALOG,HANDOFF,JOIN,REMOTE) and
                 joined == (op in (JOIN,REMOTE)))
        # Every new opening consumes the preceding prefix, even when that
        # prefix is too incomplete to refine the following request.
        if opened:
            flags = s.flags.get(service,0)
            s.bound = not s.incomplete and not (flags & MISSING) and (flags & 3) != 3
            s.incomplete = False
            s.flags.clear()
            s.length = 0
            s.order = 1
        else:
            s.bound = s.bound and route and op != DESCRIBE
            if rotated or self.tied or s.length == DEPTH:
                s.incomplete = True
                s.flags.clear()
                s.length = 0
            if not s.incomplete:
                if op == UNKNOWN or type(status) is not int:
                    denial = MISSING
                elif status == 401:
                    if op == CATALOG:
                        denial = READ_DENIED
                    elif op == OTHER:
                        denial = OTHER_DENIED
                if denial:
                    s.flags[service] = s.flags.get(service,0) | denial
            if route and ((op == HANDOFF and s.order == 1) or
                          (op == JOIN and s.order == 2) or
                          (op == CATALOG and s.order == 3)):
                s.order += 1
            else:
                s.order = 0
        s.length += 1
        s.route = opened or route
        s.routed = route and (s.routed or (s.handed and op == JOIN))
        s.handed = route and op == HANDOFF
        s.read = route and op == CATALOG
        catalog = success and not auth and not joined and kind == CATALOG and q[2] == 'GET'
        s.catalog = opened or (catalog and not self.tied)
        s.from_open = opened or (s.catalog and s.from_open)
        s.reads = min(2, s.reads + 1) if s.catalog and not opened else 0
        raised = granted and op == OPEN and not self.prefix_tied and rotated
        transferred = ((kind == HANDOFF and q[2] == 'POST') or
                       (kind == REMOTE and q[2] == 'GET' and joined))
        carried = not self.prefix_tied and success and not auth and (catalog or transferred)
        s.prefix = raised or carried
        s.active = raised or (carried and s.active)
        s.local_read = carried and catalog
        s.at, s.service, s.token = self.now, service, q[0]
        s.seen = False
        s.watch = s.route or s.prefix or s.catalog
        self.lines[after] = s

    def finish(self, token, *, authorizations=None, ordinary=None):
        call = self.ingress.pending
        ok = self.ingress.finish(token, authorizations=authorizations, ordinary=ordinary)
        if not ok:
            self.fallback(ALL)
        if self.disabled:
            return ok
        if ordinary is None:
            result, granted, _ = reconcile(call,authorizations)
            self.close(call,result[1],None,False,granted,True)
        else:
            result = ordinary[0]
            if type(result) is not Result or type(result[3]) is not bool:
                self.fallback(ALL)
                return ok
            self.close(call,result[1],result[2],result[3],False,False)
        return ok
