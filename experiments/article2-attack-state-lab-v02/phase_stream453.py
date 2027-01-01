"""Passive two-lane forecasts using only a prefix of an ordered event stream.

An issue and its observed status split one server registration. The forecast
is emitted between the two calls. A later client completion binds a lane.
The source assigns consecutive serials BEFORE any loss (including both
parts of the registration). Receiver-assigned serials cannot detect loss.

Construct only at an independently known empty start of a new task pair.
After a gap or contradiction all outputs are indeterminate until an explicit
new-cycle reset. An empty queue during a task is not such a boundary.
"""
from phase_continuation451 import MASKS, History, Pending
from phase_request_graph402 import ALL, _check_op

UNAVAILABLE = (0,) * len(MASKS)
UNKNOWN = (ALL,) * len(MASKS)
UNRESOLVED = (UNKNOWN,) * 3


class Stream:
    def __init__(self, rule, *, collapse=False):
        if type(collapse) is not bool:
            raise ValueError("invalid mode")
        self.rule = rule
        self.collapse = collapse
        self.reset(0, confirmed_idle=True)

    def reset(self, serial, *, confirmed_idle):
        """Begin a fresh cycle at the specified first serial, with no inherited history."""
        self.valid = False
        if confirmed_idle is not True or type(serial) is not int or serial < 0:
            raise ValueError("new empty cycle required")
        self._lanes = (History(self.rule), History(self.rule))
        self._pending = Pending()
        self._op = None
        self.ambiguous = self.singletons = 0
        self.next_serial = serial
        self.valid = True

    @property
    def idle(self):
        return self.valid and self._op is None and self._pending.states == {(None, None)}

    def _accept(self, serial, *, awaiting):
        if (not self.valid or type(serial) is not int or serial != self.next_serial
                or (self._op is not None) != awaiting):
            self.valid = False
            return False
        self.next_serial += 1
        return True

    def issue(self, serial, op):
        """Return lane 0, lane 1, union in MASKS order before inspecting a status.

        A zero tuple only denotes a lane occupied in every compatible
        assignment. Use the union unless the current caller is independently
        bound. A routing contradiction cannot justify an empty phase set.
        """
        if not self._accept(serial, awaiting=False):
            return UNRESOLVED
        try:
            _check_op(op)
        except ValueError:
            self.valid = False
            return UNRESOLVED
        free = [any(pair[i] is None for pair in self._pending.states) for i in (0, 1)]
        if not any(free):
            self.valid = False
            return UNRESOLVED
        self._op = op
        a, b = (lane.issue(op) if available else UNAVAILABLE
                for lane, available in zip(self._lanes, free, strict=True))
        return a, b, tuple(x | y for x, y in zip(a, b, strict=True))

    def observe(self, serial, code):
        """Complete the current server registration. Never revise its forecast."""
        if not self._accept(serial, awaiting=True):
            return False
        try:
            self._pending.append(self._op, code)
        except ValueError:
            self.valid = False
            return False
        self._op = None
        return True

    def finish(self, serial, lane, code):
        """Deliver a client completion to exactly one line of history."""
        if not self._accept(serial, awaiting=False):
            return False
        try:
            ambiguous, kinds = self._pending.finish(lane, code)
        except ValueError:
            self.valid = False
            return False
        self.ambiguous += int(ambiguous)
        self.singletons += int(ambiguous and len(kinds) == 1)
        # Multiple registrations can carry the same operation. Retain the
        # type without choosing a registration or guessing its identity.
        options = (len(kinds) > 1 if self.collapse else ambiguous, kinds)
        self._lanes[lane].finish(options, code)
        return True
