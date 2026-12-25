"""Completed-event summaries from a passive observer of two bound channels."""
from collections import deque
from typing import NamedTuple
from phase_request_wake import Wake, MS, BURST, UNKNOWN

NAMES = ('base','confirm','closed','quiet','joint')


class Prefix(NamedTuple):
    through: int
    count: int
    last: int
    triple: bool


class Reporter:
    """One trusted source. The half-open history ends immediately before through."""

    def __init__(self):
        self.tail = deque(maxlen=3)
        self.n = 0
        self.last = -1
        self.triple = -1
        self.through = -1
        self.valid = True

    def add(self, at, seq):
        if not (type(at) is int and type(seq) is int and at>=0 and at>self.last
                and at>=self.through and seq==self.n+1):
            self.valid = False
            return
        if at-self.last>=BURST:
            self.tail.clear()
        self.tail.append(at)
        self.n,self.last = seq,at
        if len(self.tail)==3:
            self.triple = self.tail[0]

    def read(self,t):
        if not (self.valid and type(t) is int and t>self.last and t>self.through):
            self.valid = False
            return None
        self.through = t
        return Prefix(t,self.n,self.last,self.triple>=0 and t-self.triple<=250*MS)


def valid(p,t):
    return (type(p) is Prefix and type(p.through) is int and 0<=p.through<=t
            and type(p.count) is int and p.count>=0 and type(p.last) is int
            and type(p.triple) is bool and (not p.triple or (p.count>=3 and
            p.through-p.last<=250*MS))
            and (0<=p.last<p.through if p.count else p.last==-1))


def consistent(p,item):
    if item.at>=p.through:
        return item.seq>p.count
    return (item.seq==p.count and item.at==p.last) or (item.seq<p.count and item.at<p.last)


class Verified:
    """Do not infer the end of a pair from a timeout on the notification link."""
    def __init__(self):
        self.monitor = Wake()
        self.latest = None
        self.trusted = None
        self.received = [-1,-1]

    def ingest(self,t,item):
        self.monitor.ingest(t,item)
        if self.monitor.valid:
            if self.trusted is not None and not consistent(self.trusted[item.lane],item):
                self.monitor.valid = False
                return
            self.received[item.lane] = item.at

    def publish(self,t,parts):
        if not self.monitor._time(t):
            return
        old = self.trusted
        self.latest = None
        if parts is None:
            return
        if not (type(parts) is tuple and len(parts)==2 and all(valid(p,t) for p in parts)
                and parts[0].through==parts[1].through):
            self.monitor.valid = False
            return
        if old is not None and any(p.through<=b.through or p.count<b.count
                or (p.count==b.count and (p.last!=b.last or (p.triple and not b.triple)))
                or (p.count>b.count and p.last<b.through)
                for p,b in zip(parts,old)):
            self.monitor.valid = False
            return
        for lane,p in enumerate(parts):
            for item in self.monitor.tail[lane]:
                if not consistent(p,item):
                    self.monitor.valid = False
                    return
        self.latest = self.trusted = parts

    def evaluate(self,t,base):
        baseline,_,_,confirm = self.monitor.evaluate(t,base)
        if not self.monitor.valid:
            return (UNKNOWN,)*len(NAMES)
        current = self.latest
        fresh = current is not None and t-current[0].through<50*MS
        quiet = baseline
        if fresh and baseline==UNKNOWN:
            for i,p in enumerate(current):
                other = current[1-i]
                if (p.triple and t-p.last<=250*MS and
                        (other.count==0 or other.through-other.last>=250*MS)
                        and self.received[1-i]<other.through):
                    quiet = 0
        closed = baseline
        if self.monitor.candidate:
            first,second = self.monitor.candidate
            closed = UNKNOWN
            if second is not None and fresh:
                report = current[first.lane]
                if (report.through>=first.at+BURST and report.count==first.seq+1
                        and report.last==self.received[first.lane]):
                    closed = 1
            joint = closed
        else:
            joint = quiet
        return baseline,confirm,closed,quiet,joint
