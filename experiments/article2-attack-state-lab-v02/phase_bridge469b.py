"""Join a closed handoff manifest with terminal facts from its receiver.

One logical task can use a reused service slot. A unique admission and
unique tickets, an immutable final manifest and irrevocable resolutions
are required. The observer never infers retirement from silence.
"""


def ident(value):
    return type(value) is int and value >= 0


def valid(key):
    return type(key) is tuple and len(key) == 2 and all(map(ident, key))


class Bridge:
    """One exact 469 checkpoint per serial task, one or more obligations.

    The caller must bind the sources to the same model and admission. Only
    authenticated terminal records can be joined. There is no timer expiry.
    """

    def __init__(self, table, key, checkpoint):
        if not valid(key):
            raise ValueError('invalid slot or admission')
        self.key = key
        self.lane = table.start(checkpoint)
        self.tickets = None
        self.finished = set()
        self.current = None

    def _retire(self):
        if (self.lane.closed or self.current is not None or self.tickets is None
                or not self.tickets <= self.finished):
            return False
        self.lane.withdraw()
        return True

    def freeze(self, key, tickets):
        if not valid(key) or self.key != key:
            return False
        if (type(tickets) is not tuple or not all(map(ident, tickets))
                or len(tickets) != len(set(tickets))):
            raise ValueError('invalid manifest')
        final = frozenset(tickets)
        if self.tickets is not None and final != self.tickets:
            raise ValueError('conflicting manifests')
        self.tickets = final
        return self._retire()

    def observe(self, key, ticket, status):
        if not valid(key) or self.key != key or not ident(ticket):
            return False
        if status not in ('complete', 'cancelled'):
            return False
        self.finished.add(ticket)
        return self._retire()

    def begin(self, key, ticket, op):
        if (not valid(key) or self.key != key or not ident(ticket)
                or self.tickets is None or ticket not in self.tickets
                or ticket in self.finished or self.lane.closed):
            raise ValueError('no live handoff for that operation')
        mask = self.lane.begin(op)
        self.current = ticket
        return mask

    def finish(self, code):
        self.lane.finish(code)
        self.current = None
        return self._retire()
