"""Passive request replay with an independently checked local read receipt.

The service processes full requests even when an observer loses an object.
No activity, intent or phase is inferred from a missing acknowledgement.
One writer, one consumer, strictly serialized groups on an owned channel.
"""
from ctypes import c_char_p, c_int
from typing import NamedTuple

from phase_request_early import NativeStream, Stream, lookup
from phase_request_sqlite_probe import Native, U, PTR, WIDTH, FIELDS, group
from phase_request_recovery import Missing
from phase_request_series import Intake
from phase_request_resilient import Hint
from phase_request_history import Query


class Result(NamedTuple):
    generation: int
    serial: int
    first: int
    total: int


def verify(item, result, gen, serial, n):
    """Match the first value and checksum to the requested service/verb/object."""
    if (type(item) is not Intake or type(item.query) is not Query
            or type(result) is not Result or any(type(v) is not int for v in result)
            or any(type(v) is not int for v in (gen, serial, n, item.service, item.query.resource))
            or not 1 <= gen < 2**64 or not 1 <= serial < 2**64 or n not in (1, 256)
            or result[:2] != (gen, serial) or type(item.query.method) is not str
            or item.query.method not in ('GET', 'POST') or not 0 <= item.service < 3
            or not 0 <= item.query.resource < 256):
        return False
    verb = int(item.query.method == 'POST')
    base = 256 * (512 * item.service + 2 * item.query.resource + verb)
    return result.first == base + 1 and result.total == n * base + n * (n + 1) // 2


class Catalog(Native):
    """The native module uses a private, query-only catalog for each reader."""
    def __init__(self, path, cell, *, executor):
        if type(executor) is not bool:
            raise ValueError('bad role')
        super().__init__(path, cell, executor=False)
        self.executor = executor
        if executor:
            init = self.lib.init_catalog
            init.argtypes, init.restype = [PTR], c_int
            self._read = self.lib.catalog
            self._read.argtypes = [c_int,U,U,c_int,U,U,c_char_p,U,PTR,PTR]
            self._read.restype = c_int
            self.data = (U*(FIELDS*WIDTH))()
            self.extra = (U*(3+3*WIDTH))()
            if not init(cell):
                raise RuntimeError('catalog init')

    def read(self, *args, **kwargs):
        raise ValueError('full request required')

    def packet(self, mode, gen, first, n, opened, width, body):
        if (not self.executor or self.closed or type(mode) is not int or mode not in (0,1,2)
                or type(n) is not int or n not in (1,256) or type(body) is not bytes):
            raise ValueError('bad request')
        group(gen, first, opened, width)
        if not self._read(mode, gen, first, n, opened, width, body, len(body),
                          self.data, self.extra):
            raise ValueError('bad catalog group')
        rows = [self.data[i:i+FIELDS] for i in range(0, width*FIELDS, FIELDS)]
        return rows, self.extra[:3+3*width]


class Confirmed(NativeStream):
    """Add a recovered object only on completion. Never revise an issued mask.

    A sensor may see a repeat bit but omit the resource number. The served
    resource must agree with the original sensor input on a separate channel.
    A missing receipt leaves the object unobserved. Reject a crossed receipt.
    """
    def __init__(self, *args):
        super().__init__(*args)
        self.envelope = None
        self.last_gen = self.last_serial = self.restored = 0

    def submit(self, tick, wire, observed, gen, first, n):
        if (any(type(x) is not int for x in (gen, first, n))
                or not self.last_gen < gen < 2**64 or not self.last_serial < first < 2**64
                or n not in (1, 256) or type(wire) is not tuple
                or first + len(wire) > 2**64 or self.envelope is not None):
            self._stop()
            raise ValueError('invalid envelope')
        payload = self.issue(tick, wire, observed, complete=True)
        if self.valid:
            self.envelope = gen, first, n, observed
        return payload

    def commit(self, links, receipts):
        if self.envelope is None or self.pending is None or not self.valid:
            return self._stop()
        gen, first, n, observed = self.envelope
        self.envelope = None
        if (type(receipts) is not tuple or len(receipts) != len(observed)
                or any(z is not None and not verify(item, z, gen, first+j, n)
                       for j, (item,z) in enumerate(zip(observed, receipts, strict=True)))):
            return self._stop()
        self.last_gen, self.last_serial = gen, first + len(receipts)-1
        if len(self.pending) != 5:
            # General slow path may have started a partial history. Do not mix
            # two histories or restore objects if the compiled path was unavailable.
            return super().finish(links)
        tick, wire, payload, _, _ = self.pending
        fields, count = [], 0
        for field, item, mask, result in zip(wire, observed, payload, receipts, strict=True):
            q = item.query
            hidden = type(field) is Missing
            if hidden:
                bit = (item.service,q.resource) in self.recent.get(q.before, ())
                field = Hint(q.request,q.before,q.method,item.service,bit)
            if lookup(self.obs.tables.get(q.before), tick, field) != mask:
                return self._stop()
            if hidden and result is not None:
                # Decode the key from the data returned by SQLite, not a phase label.
                loc, verb = divmod((result.first-1)//256, 2)
                host, obj = divmod(loc, 256)
                field = Intake(Query(q.request,q.before,obj,('GET','POST')[verb]), host)
                count += 1
            fields.append(field)
        self.obs.begin(tick, tuple(fields), complete=True)
        if not self.obs.model.valid:
            return self._stop()
        # The call above stages only future history. The caller retains the
        # exact pre-receipt payload, which was checked against its partial input.
        self.pending = tick, tuple(fields), payload, True
        if not Stream.finish(self, links):
            return False
        self.restored += count
        return True
