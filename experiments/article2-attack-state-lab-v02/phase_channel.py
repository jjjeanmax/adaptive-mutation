"""One observed executor channel per active assignment. No phase or role inputs."""
from typing import NamedTuple
from phase_attribution import Route, time_ok, valid


class Request(NamedTuple):
    session: str
    task: str
    version: int
    call: str
    serial: int
    issued: int


class Receipt(NamedTuple):
    request: Request
    start: int
    end: int
    count: int


class Channel:
    """Single writer, bounded epoch. Bind a source at enrollment, never by a claim.

    The caller must receive opening and read records on this enrolled endpoint.
    The internal serial is assigned by the executor. The external call key must
    be reserved on only one channel; callers flag duplicate reservations.
    No clock conversion is inferred, all times must be on the same clock.
    """
    def __init__(self, session, task, version, wait):
        if not (valid(session) and valid(task) and time_ok(version) and type(wait) is bool):
            raise ValueError('invalid assignment')
        self.key = (session, task, version)
        self.wait = wait
        self.open = {}
        self.used = set()
        self.serial = 0
        self.closed = False
        self.last = 0

    def close(self):
        self.open.clear()
        self.closed = True

    def register(self, req, received):
        if self.closed or type(req) is not Request or not valid(req.call):
            return False
        if req.call in self.used:
            self.open.pop(req.call, None)
            return False
        self.used.add(req.call)
        if (not time_ok(received) or received < self.last
                or not time_ok(req.issued) or req.issued > received
                or not time_ok(req.serial) or req.serial <= self.serial
                or not time_ok(req.version) or req[:3] != self.key):
            return False
        self.open[req.call] = (req, received)
        self.serial = req.serial
        self.last = received
        return True

    def resolve(self, call, result, arrived, cut, expected, *, unique):
        """One irreversible answer for a registered call. Never default to q0."""
        if self.closed:
            return Route(None, 'retired')
        if not valid(call):
            return Route(None, 'invalid_call')
        self.used.add(call)
        record = self.open.pop(call, None)
        if record is None:
            return Route(None, 'missing')
        req, received = record
        if unique is not True:
            return Route(None, 'ambiguous')
        if (type(result) is not Receipt or type(result.request) is not Request
                or any(not time_ok(x) for x in result.request[2:3]+result.request[4:])
                or result.request != req):
            return Route(None, 'scope')
        if (not all(time_ok(x) for x in (result.start,result.end,arrived,cut))
                or arrived < self.last or not req.issued < result.start <= result.end <= arrived < cut):
            return Route(None, 'clock')
        self.last = arrived
        if self.wait and received >= result.start:
            return Route(None, 'late_registration')
        if not time_ok(result.count) or not time_ok(expected) or result.count != expected:
            return Route(None, 'result')
        return Route(req.task, 'observed')
