"""One trusted task issuer and one local worker, independent of phase reports."""
from struct import Struct
from time import perf_counter_ns

WORK = Struct('<QQQ')


class WorkDispatch:
    """One numerical job in flight. Control traffic stays on a separate pipe."""
    def __init__(self,ctx,control):
        self.control = control
        self._data = ctx.RawArray('Q',3)
        self._ready = ctx.Semaphore(0)
        self._free = ctx.Semaphore(1)
        self._last = 0

    def send(self,value):
        self.control.send(value)

    def recv(self):
        return self.control.recv()

    def close(self):
        self.control.close()

    def send_bytes(self,message):
        number,pos,start = WORK.unpack(message)
        if number!=self._last+1 or not pos:
            raise ValueError('invalid numerical work order')
        if not self._free.acquire(False):
            raise RuntimeError('unread command')
        self._data[0],self._data[1],self._data[2] = number,pos,start
        self._last = number
        self._ready.release()

    def receive(self,expected,pos):
        if not self._ready.acquire(timeout=12):
            raise TimeoutError('no numerical job')
        number,offset,start = self._data[:]
        stamp = perf_counter_ns()
        if (number,offset)!=(expected,pos) or start>stamp:
            raise ValueError('wrong numerical job')
        self._free.release()
        return start,stamp
