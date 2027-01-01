"""Passive evidence for a new observation phase in a versioned lab service.

The current target, a monotonically increasing revision and actual receipt
are trusted only within one sequential job. A conflicting binding alone
cannot establish incident membership. No action may be authorized here.
"""

NAMES = ('direct','code','context','version','safe','incident')


def _valid(stamp):
    return (type(stamp) is tuple and len(stamp)==2 and type(stamp[0]) is int
            and stamp[0]>=0 and type(stamp[1]) is str and stamp[1]
            and stamp[1]!='registry')


class Rebinding:
    """The last result before a real application pause. Never read a future request."""

    def __init__(self):
        self._number = 0
        self._last = None
        self._stamp = None
        self._closed = False

    def close(self):
        self._closed = True
        self._last = None

    def _need(self, ok):
        if not ok or self._closed:
            self.close()
            raise ValueError('invalid sequential job or observation')

    def _observe(self, stamp):
        if stamp is None:
            return
        self._need(_valid(stamp))
        if self._stamp is not None:
            self._need(stamp[0]>self._stamp[0] or stamp==self._stamp)
        self._stamp = stamp

    def completed(self,number,site,mask,code,delivered,before,after):
        self._need(type(number) is int and number==self._number
                   and type(site) is str and bool(site)
                   and type(mask) is int and 1<=mask<=63
                   and type(delivered) is bool
                   and (code is None or (type(code) is int and
                        (100<=code<=599 or (not delivered and code==0)))))
        self._number+=1
        self._observe(before)
        self._observe(after)
        self._last=None
        if not delivered or site=='registry':
            return
        self._last=(mask,code,site,before,after)

    def pause(self,current):
        self._observe(current)
        last,self._last=self._last,None
        if last is None:
            return (None,)*len(NAMES)
        mask,code,site,before,after=last
        witness=(before is not None and before==after==current and site!=current[1])
        direct=code==409
        inferred=direct or (witness and code is None)
        context=mask!=1
        return (2 if direct else None,
                2 if direct and context else None,
                2 if inferred and context else None,
                2 if witness and (code is None or direct) and context else None,
                3 if inferred and context else None,
                2 if inferred and not mask&1 else None)
