"""Record the earliest available forecast at an existing work boundary."""
from time import perf_counter_ns


class DuringWork:
    def __init__(self, slot, counter):
        self.slot = slot
        self.counter = counter
        self.applied = None
        self.attempts = 0
        self.spent = 0

    def observe(self, serial, pos, start, final):
        """One nonblocking call per boundary, stopping after the first hit."""
        if self.applied is not None:
            raise ValueError('observation already applied')
        if type(final) is not bool:
            raise ValueError('missing final boundary marker')
        begin = perf_counter_ns()
        self.attempts += 1
        value = self.slot.take(serial,pos,start)
        if value is None and not final:
            self.spent += perf_counter_ns()-begin
            return False
        issued,mask,received = (start,63,0) if value is None else value
        chosen,use,end = self.counter.record(serial,pos,start,mask,issued)
        self.applied = (begin,received,use,end,issued,mask,chosen,value is not None)
        self.spent += perf_counter_ns()-begin
        return True
