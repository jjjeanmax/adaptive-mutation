"""A bounded correction for a previously unseen return from a handoff.

Training only: learn which first operations are shared by restarts from
several different active phases and missing after a handoff. No result code
of the current request, role, time, identity or truth enters the classifier.
"""
from collections import defaultdict
from phase_scope467 import ALPHABET, _check_code


class Support:
    def __init__(self,lines):
        starts,seen,into = set(),set(),defaultdict(set)
        for line in lines:
            prev = None
            for op,_,q in line:
                if type(op) is not str or op not in ALPHABET or type(q) is not int or q not in range(6):
                    raise ValueError('bad training observation')
                if prev==4:
                    seen.add(op)
                if q==1 and prev is not None:
                    if prev==0:
                        starts.add(op)
                    elif prev!=1:
                        into[op].add(prev)
                prev=q
        if not seen or not starts:
            raise ValueError('insufficient coverage')
        self.restart=frozenset(op for op in starts-seen if len(into[op])>=2)


class Return:
    """One correction, no recursive feedback into the frozen reference.

    A service notice is supplied only if already delivered for the previous
    call's own destination. It says nothing about another service's state.
    """
    MODES = ('base','switch','pooled','union','operation','code')

    def __init__(self,machine,support,mode):
        if mode not in self.MODES:
            raise ValueError('unknown rule')
        self.mode,self.support = mode,support
        self.lane = machine.start()
        self.prev = None
        self.open = None

    def begin(self,op):
        raw = self.lane.begin(op)
        self.open = (raw,op)
        if self.prev is None or self.mode=='base' or op not in self.support.restart:
            return raw
        prior,last,code,notice = self.prev
        if self.mode=='operation':
            return 2 if last in ('H','J') else raw
        if prior!=16:
            return raw
        if self.mode=='union':
            return raw|2
        if self.mode=='switch' and not notice:
            return raw
        if self.mode=='code' and code!=409:
            return raw
        return 2

    def finish(self,code,*,notice=False):
        if type(notice) is not bool or self.open is None:
            raise ValueError('missing operation or malformed notice')
        _check_code(code)
        self.lane.finish(code)
        self.prev = (*self.open,code,notice)
        self.open = None
