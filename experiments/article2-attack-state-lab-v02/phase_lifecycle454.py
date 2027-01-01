"""Passive job release for one generation, single owner and one task queue.

The owner registers all continuations before closing the last outstanding
ticket. Queue acceptance and execution are distinct. A complete owner view
may repair a lost notification. No phase label is inferred.
"""


class Ledger:
    def __init__(self, generation):
        if type(generation) is not int or generation <= 0:
            raise ValueError("invalid generation")
        self.generation = generation
        self.serial = 0
        self.open = set()
        self.running = set()
        self.seen = set()
        self.valid = True

    def apply(self, event):
        generation, seq, kind, ticket = event
        if type(generation) is not int or generation != self.generation:
            return False
        ok = (self.valid and type(seq) is int and seq == self.serial
              and type(ticket) is int and ticket >= 0)
        if ok and kind == "admit" and ticket not in self.seen and (self.open or not self.seen):
            self.seen.add(ticket)
            self.open.add(ticket)
        elif ok and kind == "begin" and ticket in self.open and ticket not in self.running:
            self.running.add(ticket)
        elif ok and kind == "close" and ticket in self.open:
            self.open.remove(ticket)
            self.running.discard(ticket)
        else:
            self.valid = False
            return False
        self.serial += 1
        return True

    def view(self):
        return (self.generation, self.serial, self.valid and bool(self.seen),
                len(self.open), len(self.running))

    def release(self, current=None):
        """current must be a fresh, trusted owner snapshot read for this decision."""
        g, serial, complete, remaining, running = self.view() if current is None else current
        return (type(g) is int and g == self.generation and complete is True
                and type(serial) is int and serial >= max(2, self.serial)
                and type(remaining) is int and type(running) is int
                and remaining == running == 0)
