"""One passive in-process decision for one already started numerical job.

A single event loop owns this receiver. Binding identity is local only.
The operation continues after registration. No policy is invoked here.
"""
from time import perf_counter_ns
from phase_request_decision_counter import ALL,DecisionCounter


class Job:
    __slots__=('serial','position','started')

    def __init__(self,serial,position,started):
        self.serial=serial
        self.position=position
        self.started=started


class Receiver:
    def __init__(self,previous=0,clock=perf_counter_ns):
        self.clock=clock
        self.counter=DecisionCounter(previous,clock)
        self.active=None
        self.serial=previous
        self.position=0

    def begin(self,serial,position,started):
        if (self.active is not None or type(serial) is not int or serial!=self.serial+1
                or type(position) is not int or position!=self.position+1
                or type(started) is not int or started<0):
            raise ValueError('wrong active job')
        job=Job(serial,position,started)
        self.active=job,serial,position,started
        return job

    def receive(self,job,mask,issued):
        received=self.clock()
        if self.active is None or self.active[0] is not job:
            raise ValueError('foreign or closed work')
        _,serial,pos,start=self.active
        if ((job.serial,job.position,job.started)!=(serial,pos,start)
                or type(issued) is not int or not start<=issued<=received):
            raise ValueError('wrong work or time')
        applied,begin,done=self.counter.record(serial,pos,start,mask,issued)
        if received>begin:
            raise RuntimeError('clock moved backwards')
        self.active=None
        self.serial=serial
        self.position=pos
        return received,begin,done,applied

    def observe(self,job,observer,event,proof):
        if self.active is None or self.active[0] is not job:
            raise ValueError('inactive work')
        failed=False
        try:
            at,q,receipts,notice,change,batch=event
            mask=observer.continuation(at,q,receipts,notice=notice,change=change,
                                       proof=proof,notes=batch).joint
            if type(mask) is not int or not 1<=mask<=ALL or observer.broken:
                failed=True
        except Exception:
            failed=True
        if failed:
            mask=ALL
        issued=self.clock()
        return issued,*self.receive(job,mask,issued),mask,failed
