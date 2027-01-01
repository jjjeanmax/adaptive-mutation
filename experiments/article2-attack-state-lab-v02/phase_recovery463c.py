"""Passive owner ledger and state retained at the advice consumer, not subscriber."""
from threading import Lock


class Owner:
    """Same local namespace can be reused. Admission identifies each incarnation."""
    def __init__(self):
        self.rows = {}
        self.lock = Lock()

    def register(self,key,ticket):
        with self.lock:
            if key in self.rows:
                raise ValueError('key already allocated')
            self.rows[key] = ({ticket},set())

    def child(self,key,ticket):
        with self.lock:
            pending,done = self.rows[key]
            if not pending or ticket in pending or ticket in done:
                raise ValueError('sealed or duplicate child')
            pending.add(ticket)

    def done(self,key,ticket):
        with self.lock:
            pending,done = self.rows[key]
            if ticket not in pending:
                raise ValueError('unknown obligation')
            pending.remove(ticket)
            done.add(ticket)
            return not pending

    def snapshot(self,key,*,available=True):
        if not available:
            return None
        with self.lock:
            if key not in self.rows:
                return None
            pending,_ = self.rows[key]
            return key,len(pending)


class Latch:
    """One retained consumer slot, independent of subscriber restart."""
    def __init__(self,key,flags,method):
        if method not in ('push','recover','number','write') or len(key)!=3:
            raise ValueError('invalid binding')
        if type(flags) is not tuple or len(flags)!=3 or any(type(x) is not bool for x in flags):
            raise ValueError('invalid warning')
        self.key = key
        self.method = method
        self.flags = flags

    def matches(self,key):
        return key[:2]==self.key[:2] if self.method=='number' else key==self.key

    def read(self,key):
        return self.flags if self.matches(key) else (False,)*3

    def notice(self,kind,key):
        if kind not in ('close','write'):
            raise ValueError('unknown event')
        if (kind=='write')!=(self.method=='write') or not self.matches(key):
            return False
        return self.clear()

    def reconcile(self,answer):
        if self.method!='recover' or answer is None:
            return False
        key,pending = answer
        if key!=self.key or type(pending) is not int or pending!=0:
            return False
        return self.clear()

    def clear(self):
        if not any(self.flags):
            return False
        self.flags = (False,)*3
        return True
