"""Passive per-invocation scoring for previously enrolled task channels.

Model clocks start at each call's origin. Observation rows use relative
timestamps (as in phase_monitor), receiver times are absolute monotonic ns.
The collector binds the whole input history to a call before observation.
Selecting an invocation does not attribute a pre-existing aggregate stream.
"""
from phase_invocation import Invocation, ALL, time_ok, valid
from phase_monitor import Monitor, Receiver, View, require, key
from phase_recheck import RecheckMonitor, RecheckReceiver


def scope(c):
    require(type(c) is Invocation and time_ok(c.serial) and valid(c.call))
    key(dict(session=c.session, task=c.task))
    key(dict(session=c.session, task=c.call))
    return c.session, c.task


def same(a,b):
    if type(a) is not Invocation or not time_ok(a.serial):
        return False
    return a == b and all(valid(s) for s in (a.task,a.session,a.call))


class CallStream:
    """One bounded batch, separate histories keyed by session and fresh call.

    Serial numbers advance per task and the registered call may not be reused.
    A new stream begins at the first monitor tick, even within the same task.
    """
    def __init__(self, mode='agree'):
        require(mode in ('agree','confirm'))
        self.engine = Monitor() if mode == 'agree' else RecheckMonitor()
        self.latest = {}
        self.live = {}
        self.used = set()

    def begin(self,c):
        pair=scope(c)
        require(pair not in self.live and c.serial>self.latest.get(pair,-1)
                and c.call not in self.used)
        self.live[pair]=c
        self.latest[pair]=c.serial
        self.used.add(c.call)

    def update(self,c,row):
        pair=scope(c)
        require(c==self.live.get(pair) and key(row)==pair)
        # Internally a fresh model task id is used. It never becomes a feature.
        packet=self.engine.update(dict(row,task=c.call))
        if packet['final']:
            del self.live[pair]
        return dict(invocation=c, packet=packet)


class CallConsumer:
    """Independent subscription. No owner key, no usable single phase.

    The owner must name the active call at use, independently of the
    observation channel. Late packets cannot start a call or refresh expiry.
    """
    def __init__(self,session,task,mode='agree'):
        require(mode in ('agree','confirm'))
        self.pair=key(dict(session=session,task=task))
        self.mode=mode
        self.last=-1
        self.serial=-1
        self.live=None
        self.used=set()

    def _time(self,at):
        require(time_ok(at) and at>=self.last)
        self.last=at

    def begin(self,c,origin,received):
        require(scope(c)==self.pair and time_ok(origin) and time_ok(received)
                and origin<=received and c.serial>self.serial and c.call not in self.used)
        self._time(received)
        self.live=c
        self.serial=c.serial
        self.origin=origin
        self.used.add(c.call)
        self.rx=Receiver() if self.mode=='agree' else RecheckReceiver()

    def receive(self,envelope,at):
        self._time(at)
        require(type(envelope) is dict and set(envelope)=={'invocation','packet'})
        c,msg=envelope['invocation'],envelope['packet']
        if not same(c,self.live):
            return False
        require(type(msg) is dict and key(msg)==(c.session,c.call))
        self.rx.receive(msg,at-self.origin)
        if msg['final']:
            self.live=None
        return True

    def end(self,c,at):
        self._time(at)
        if not same(c,self.live):
            return False
        self.live=None
        return True

    def current(self,owner,at):
        self._time(at)
        if self.live is None or not same(owner,self.live):
            return View(ALL,'unverified_invocation')
        result=self.rx.current(owner.session,owner.call,at-self.origin)
        def absolute(t):
            return None if t is None else self.origin+t
        return View(result.possible,result.reason,absolute(result.request_ns),
                    absolute(result.received_ns),absolute(result.expires_ns))
