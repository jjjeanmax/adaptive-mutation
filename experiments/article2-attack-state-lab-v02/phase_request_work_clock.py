"""Passive request features on the order of local operations, study 334B.

The caller supplies one authenticated task epoch with ordered physical
timestamps. Physical freshness, task expiry and authorization stay outside.
This module is a feature transform for comparison, never a proof of liveness.
"""
from phase_request_arrival import Call
from phase_request_cadence import Cadence, Paced, STEP
from phase_request_handler_history import FORWARD


class WorkClock(Cadence):
    """Charge half a unit for each leg of a linked two-operation sequence.

    Only a previous *distinct* tick with one operation may set a link.
    The first arrival at a tick sets its coordinate. A tie cannot change
    that coordinate, and breaks continuity for the following tick.
    """
    def __init__(self):
        super().__init__(fixed=True)
        self.previous = None
        self.current = None

    @staticmethod
    def linked(a,b):
        if a is None:
            return False
        return ((a.method==b.method=='GET' and a.service!=b.service) or
                (a.method==b.method=='POST' and a.service==b.service and
                 a.kind==b.kind==FORWARD))

    def advance(self,tick):
        if type(self.current) is not Call:
            raise ValueError('missing operation')
        before = len(self.ticks)
        value = super().advance(tick)
        if before==len(self.ticks):
            self.previous = None
        else:
            if self.linked(self.previous,self.current):
                value -= STEP//2
                self.features[-1] = value
            self.previous = self.current
        return value

    def translate(self,event):
        self.current = event[1]
        try:
            return super().translate(event)
        finally:
            self.current = None


class ByWork(Paced):
    """Use a new instance for each bound task, just as for Paced."""
    def __init__(self,core):
        super().__init__(core)
        self.clock = WorkClock()
