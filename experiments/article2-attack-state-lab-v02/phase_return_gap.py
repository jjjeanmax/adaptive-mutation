"""Passive two-client evidence for a new observation, never a command to disengage."""
from phase_monitor import STEP, FIRST, require
from phase_returns import validate
from phase_renewal import UNKNOWN, RenewalMonitor, RenewalReceiver, reply

MS = 1_000_000
KEEP = 1200 * MS
MODES = ('cadence', 'hold', 'pause', 'fixed', 'quick', 'slow', 'checked', 'unchecked')


def evidence(history, boundary, relative=True):
    """Client numbers support equality only. No roles, absolute times or task purpose."""
    if len(history) != 2:
        return False, False
    running = stopped = False
    for lane, seq in history.items():
        tail = seq[-4:]
        if len(tail) != 4 or any(status != 200 for _, status in tail):
            continue
        if not all(25*MS <= b[0]-a[0] <= 200*MS for a,b in zip(tail,tail[1:])):
            continue
        last = tail[-1][0]
        age = boundary-last
        running |= 0 < age <= 100*MS
        if (150*MS <= age <= 250*MS and (not relative or 2*age > last-tail[0][0])
                and any(k != lane and v[-1][0] > last for k,v in history.items())):
            stopped = True
    return running, stopped


class ReturnGap:
    """Ordered, append-only return feed with possible omissions. Markers are trusted.

    Count equality detects omissions only, not replacements or duplicated records.
    On a broken feed do not restore continuity until a new scope is opened.
    """
    def __init__(self, mode='cadence'):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def inspect(self, ids, tick, packet, final):
        require(type(packet) is dict and set(packet)=={'until','count','rows'}
                and type(final) is bool)
        end,n,batch = packet['until'],packet['count'],packet['rows']
        validate(batch,tick)
        require(type(end) is int and 0 <= end <= tick*STEP
                and (n is None or type(n) is int and n >= 0))
        prev,water,seen,good,history = self.entries.get(ids,(FIRST-1,0,0,True,{}))
        require(prev+1 == tick and water <= end)
        seen += len(batch)
        good = good and (self.mode=='unchecked' or n==seen) and end>water
        if good:
            left = end-KEEP
            hist = {k:[z for z in v if z[0]>=left]
                    for k,v in history.items() if v[-1][0]>=left}
            for _,t,lane,status in batch:
                if not water <= t < end or lane in hist and t <= hist[lane][-1][0]:
                    good = False
                    break
                if t>=left:
                    hist.setdefault(lane,[]).append((t,status))
            if len(hist)>2:
                good = False
        if not good:
            hist = {}
        if final:
            self.entries.pop(ids,None)
        else:
            self.entries[ids] = tick,end,seen,good,hist
        return evidence(hist,end,self.mode!='fixed')

    def apply(self, ids, tick, packet, original, status, final):
        require(type(original) is int and original in range(7))
        running,stopped = self.inspect(ids,tick,packet,final)
        return decide(self.mode,running,stopped,original,status)


def decide(mode, running, stopped, original, status):
    if status != 'observed':
        return original
    if running:
        return UNKNOWN if original==0 and mode!='pause' else original
    if stopped and original in (3,UNKNOWN) and mode!='hold':
        return 0
    return original


class GapMonitor(RenewalMonitor):
    """Input as for RenewalMonitor plus the auxiliary stream's completed prefix."""
    def __init__(self, mode='cadence'):
        require(mode!='unchecked')
        super().__init__('renew')
        self.gap = ReturnGap(mode)

    def update(self, row):
        plain = dict(row)
        packet = plain.pop('returns',None)
        ids = plain['session'],plain['task']
        tick,final = plain['tick'],plain['final']
        previous = self.gap.entries.get(ids)
        try:
            if packet is None:
                packet = dict(until=tick*STEP, count=None, rows=[])
            running,stopped = self.gap.inspect(ids,tick,packet,final)
            message = super().update(plain)
        except Exception:
            if previous is None:
                self.gap.entries.pop(ids,None)
            else:
                self.gap.entries[ids] = previous
            raise
        code = message['responses'][0][1]
        q = decide(self.gap.mode,running,stopped,code,message['source'])
        return dict(message, mode=self.gap.mode, responses=reply(tick,q,message['source']))


class GapReceiver(RenewalReceiver):
    def __init__(self, mode='cadence'):
        require(mode in MODES)
        super().__init__()
        self.mode = mode
