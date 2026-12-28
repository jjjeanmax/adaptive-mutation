"""First read in a serial, one-service registry, one instance per task.

The local caller owns the instance, its epoch and a strictly ordered clock.
A switch or unexpected operation revokes the instance. Use no other event
feed with this projection. No inference at registration or after first use.
"""
from phase_request_registration_history import RegistrationHistory
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, OPEN
from phase_request_two_lines import ALL, DEPTH, GAP


def project(model,rules,events,read_at):
    """Reference mask for a validated trace ending in a confirmed opening."""
    observer = RegistrationHistory(model,rules)
    key,receipt,proof = 'initial',(),None
    for i,(start,end,status) in enumerate(events):
        token = 'op'+str(i)
        call = Call(token,key,'POST',0,OPEN)
        observer.options(start,call,receipt,proof=proof)
        after = 'released' if status==200 else key
        proof = observer.close(Result(token,after,status,False),
                               True if status==200 else None,access_source=False)
        receipt = (Seen(token,after,end),)
        key = after
    answer = observer.options(read_at,Call('first',key,'GET',0,CATALOG),receipt,proof=proof)
    if observer.broken:
        raise ValueError('invalid compilation prefix')
    return answer.scoped


def compile_first(model,rules):
    # No previous GET, change notice, second line, transfer or independent
    # access denial in these traces. The first GET has zero elapsed span.
    # Within GAP, the estimator's remaining predicates use strict ordering.
    prefix = []
    table = []
    for i in range(DEPTH):
        t = 10*(i+1)
        table.append(project(model,rules,(*prefix,(t,t+1,200)),t+10))
        prefix.append((t,t+1,409))
    return bytes(table)


class FirstRead:
    __slots__ = ('table','epoch','count','start','done','ready')

    def __init__(self,table,epoch):
        if type(table) is not bytes or len(table)!=DEPTH or epoch is None:
            raise ValueError('invalid projection')
        self.table = table
        self.epoch = epoch
        self.count = 0
        self.start = self.done = -1
        self.ready = False

    def revoke(self):
        self.epoch = None
        self.ready = False

    def closed(self,epoch,start,end,code):
        if (self.epoch is None or self.epoch is not epoch or self.ready
                or type(start) is not int or type(end) is not int
                or not self.done<start<=end
                or self.start>=0 and start-self.start>GAP
                or type(code) is not int or code not in (200,409)):
            self.revoke()
            return
        self.start,self.done = start,end
        if code==200:
            self.ready = True
        else:
            self.count += 1
            if self.count>=DEPTH:
                self.revoke()

    def first(self,epoch,at,kind):
        ready,self.ready = self.ready,False
        valid = ready and self.epoch is epoch
        self.epoch = None
        if (valid and type(at) is int and self.done<at<=self.start+GAP
                and type(kind) is int and kind==CATALOG):
            mask = self.table[self.count]
            if 1<=mask<=ALL:
                return mask
        return ALL
