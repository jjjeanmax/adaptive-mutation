"""Passive suppression of unconfirmed q1 indications during immediate renewal.

Keep the unchanged 119 engine and checked response grammar. No history of
inferred labels, caller identities, authorized purpose or session start time.
"""
from phase_monitor import FIRST, require
from phase_renewal import UNKNOWN, Renewal, RenewalMonitor, RenewalReceiver

OPTIONS=('twice','interval1')


class CheckedRenewal:
    def __init__(self, mode='twice'):
        require(mode in OPTIONS)
        self.base=Renewal('renew')
        self.mode=mode

    @property
    def entries(self):
        return self.base.entries

    def decide(self, ids, tick, current, interval, top, score, *, status, final):
        previous=self.entries.get(ids,(FIRST-1, UNKNOWN))[1]
        q=self.base.decide(ids,tick,current,interval,top,score,status=status,final=final)
        if q!=1 or interval==1:
            return q
        if self.mode=='twice' and current==previous==1 and interval==UNKNOWN:
            return 1
        return UNKNOWN


class CheckedMonitor(RenewalMonitor):
    def __init__(self, mode='twice'):
        super().__init__()
        self.rule=CheckedRenewal(mode)


class CheckedReceiver(RenewalReceiver):
    def __init__(self, mode='twice'):
        require(mode in OPTIONS)
        super().__init__()
        self.mode=mode
