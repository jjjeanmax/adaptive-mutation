"""One trusted publisher and the currently executing local task.

The only live read is non-blocking. The blocking audit read belongs after
the measured operation has ended. A late value never changes a count.
"""
from time import perf_counter_ns as now
from phase_request_single_slot import SingleSlot, guard


class OperationSlot(SingleSlot):
    def take(self, serial, pos, release):
        if (type(serial) is not int or serial<=self._seen or type(pos) is not int or pos<1
                or type(release) is not int or release<0):
            raise ValueError('invalid current task')
        if not self._ready.acquire(False):
            return None
        number,offset,start,issued,mask,stamp = self._data[:]
        received = now()
        if ((number,offset,start)!=(serial,pos,release) or not 1<=mask<=63
                or not release<=issued<=received or stamp!=guard(number,offset,start,issued,mask)):
            raise ValueError('wrong active task')
        self._seen = serial
        self._empty.release()
        return issued,mask,received
