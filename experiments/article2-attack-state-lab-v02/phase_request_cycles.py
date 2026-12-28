"""Passive two-task cycle checks. Never narrow the set of possible phases."""
from typing import NamedTuple
from phase_request_independent_windows import IndependentWindows, OPEN, CATALOG, GAP

MODES = ('base','order','resumed','overlap','generation','paired')


class History(NamedTuple):
    count: int = 0
    previous: int = -1
    current: int = -1

    def advance(self,at):
        if type(at) is not int or at<=self.current:
            raise ValueError('invalid opening time')
        return History(self.count+1,self.current,at)


def compatible(a,b):
    if min(a.count,b.count)<1:
        return False,False
    return max(a.previous,b.previous)<min(a.current,b.current),a.count==b.count


class Cycles(IndependentWindows):
    def __init__(self):
        super().__init__()
        self.histories = {}

    def _commit(self):
        for q,r,bit,_ in self.pending:
            streams = self.histories.pop(q.before,{})
            if q.kind==OPEN and q.method=='POST' and r.status==200 and bit is True and (
                    not r.joined and q.before!=r.after):
                last = streams.get(q.service,History())
                if last.current<self.tick:
                    streams[q.service] = last.advance(self.tick)
            self.histories[r.after] = streams
        super()._commit()
        if self.unsafe or self.disabled:
            self.histories.clear()

    def issue(self,base,at,call,receipts=(),*,changed=False):
        versions = super().issue(base,at,call,receipts,changed=changed)
        if changed:
            self.histories.clear()
        order = versions[1]
        previous = (base,order,versions[5])
        no_change = previous+(order,)*3
        if (self.unsafe or self.disabled or order&1 or call.method!='GET' or
                call.kind!=CATALOG or len(self.resumed)!=2 or call.before not in self.resumed):
            return no_change
        cycles = []
        for key,row in self.resumed.items():
            item = self.histories.get(key,{}).get(call.service)
            if (not item or not 0<=row.opened==item.current or row.service!=call.service or
                    not 0<at-row.last<=GAP or not row.last<=row.receipt<at):
                return no_change
            cycles.append(item)
        common,equal = compatible(*cycles)
        return previous+(order|int(common),order|int(equal),order|int(common and equal))
