"""Fast shadow register for an internal, typed and serial broker only.

Scope/Permit/Waiters must be minted by this broker, one immutable instance
per work item, with validated positive fields and no untrusted objects.
The producer uses the very same scope and future objects on this line.
No persisted pointer, caller-supplied method index or remote identity.
Results are hypotheses for measurements only, never access grants.
"""
from phase_bound_subscribers import NONE, LIMIT


def _entry(requested, field, shared, allowed):
    hit = int(shared and not allowed)
    suspect = 1 << field
    return ((1 if requested == field else suspect,
             suspect if shared else 1,
             suspect if hit else 1,
             (1 | suspect) if shared else 1, 63), hit)


_TABLE = {(p,q,b,e): _entry(p,q,b,e)
          for p in (0,3,5) for q in (3,5) for b in (True,False) for e in (True,False)}


class Inline:
    __slots__ = ("last", "registered", "_active")

    def __init__(self):
        self.last = self.registered = self._active = None

    def begin(self, current, previous, permit, waiting, primary):
        if self._active is not None:
            raise ValueError("unfinished generation")
        self.registered = None
        if (previous is None or previous.session != current.session
                or previous.generation+1 != current.generation
                or (self.last is not None and self.last is not previous)):
            raise ValueError("missing serial predecessor")
        self.last = current
        self._active = NONE
        if (waiting is None or permit is None or waiting.scope is not current
                or permit.scope is not current or waiting.complete is not True
                or primary is None or waiting.main is not primary or waiting.pending is None
                or waiting.primary != permit.primary or waiting.other == waiting.primary
                or permit.primary not in permit.allowed):
            return None
        self._active = permit.requested, waiting.pending is primary, waiting.other in permit.allowed

    def register(self, current, field, start, clock):
        # The local broker calls begin, selects the enrolled view and
        # immediately calls register, without relinquishing ownership.
        binding = self._active
        if binding is None or self.last is not current or self.registered is not None:
            raise ValueError("out-of-order generation")
        report = NONE
        if binding is not NONE:
            order, shared, allowed = binding
            report = _TABLE.get((order, field, shared, allowed), NONE)
        sent = clock()
        if sent < start or sent-start >= LIMIT:
            report = NONE
        packet = current, report
        got = clock()
        if packet[0] is not self.last:
            raise ValueError("scope changed during local transfer")
        self.registered = packet
        self._active = None
        return report, sent, got, clock()
