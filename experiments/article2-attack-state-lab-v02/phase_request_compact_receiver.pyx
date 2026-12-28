# cython: language_level=3
"""Passive, single-thread receiver. One source, one ordered stream.

Use a distinct local job for each computation. The receive path checks
the exact binding before accounting. An observer failure records the full
set and does not discharge any other job. No decisions are executed.
"""
from time import perf_counter_ns

cdef class Job:
    cdef readonly object serial, position, started

    def __init__(self,serial,position,started):
        if self.serial is not None:
            raise ValueError('job already bound')
        self.serial=serial
        self.position=position
        self.started=started


cdef class Receiver:
    cdef object clock, serial, pos, started, previous_end
    cdef readonly Job active
    cdef list counts

    def __init__(self,previous=0,clock=perf_counter_ns):
        if self.counts is not None or type(previous) is not int or previous<0:
            raise ValueError('bad stream')
        self.clock=clock
        self.serial=previous
        self.pos=0
        self.previous_end=-1
        self.counts=[0]*64

    @property
    def totals(self):
        return tuple(self.counts)

    @property
    def counter(self):
        return self

    def begin(self,serial,position,started):
        if (self.active is not None or type(serial) is not int or serial!=self.serial+1
                or type(position) is not int or position!=self.pos+1 or type(started) is not int
                or started<0 or started<self.previous_end):
            raise ValueError('inconsistent work order')
        self.started=started
        self.active=Job(serial,position,started)
        return self.active

    cdef tuple register(self,tuple message):
        cdef Job job
        job,mask,issued=message
        if job is None or self.active is not job:
            raise ValueError('inactive or foreign work')
        received=self.clock()
        if (job.serial!=self.serial+1 or job.position!=self.pos+1 or job.started!=self.started
                or type(mask) is not int or not 1<=mask<=63 or type(issued) is not int
                or type(received) is not int or not self.started<=issued<=received):
            raise ValueError('invalid binding, mask or time')
        begin=self.clock()
        if type(begin) is not int or received>begin:
            raise RuntimeError('invalid registration clock')
        chosen=mask if begin-self.started<250000000 else 63
        self.counts[chosen]+=1
        self.serial=job.serial
        self.pos=job.position
        self.active=None
        end=self.clock()
        if type(end) is not int or end<begin:
            # The counter was modified. Do not permit a second write.
            self.previous_end=float('inf')
            raise RuntimeError('invalid completion clock')
        self.previous_end=end
        return received,begin,end,chosen

    def receive(self,job,mask,issued):
        return self.register((job,mask,issued))

    def observe(self,job,observer,event,proof):
        if self.active is None or self.active is not job:
            raise ValueError('inactive work')
        failed=False
        try:
            at,q,receipts,notice,change,batch=event
            mask=observer.continuation(at,q,receipts,notice=notice,change=change,
                                       proof=proof,notes=batch).joint
            if type(mask) is not int or not 1<=mask<=63 or observer.broken:
                failed=True
        except Exception:
            failed=True
        if failed:
            mask=63
        issued=self.clock()
        received,begin,end,applied=self.register((job,mask,issued))
        return issued,received,begin,end,applied,mask,failed
