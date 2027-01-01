"""Passive two-slot uncertainty when a client callback lacks a status."""
from functools import lru_cache

from phase_consensus463 import EMPTY,insert
from phase_resolution463d import METHODS as LEGACY,resolve
from phase_marginal447 import maximum
from phase_request_graph402 import ALL,_check_op,_check_code

METHODS = LEGACY+('votes',)


class Counts:
    """Direct empirical competitor. No inference of preceding phases."""
    def __init__(self,lines):
        self.table = {}
        for line in lines:
            history = ()
            for op,code,label in line:
                if type(label) is not int or label not in range(6):
                    raise ValueError('invalid label')
                for i in range(len(history)+1):
                    k = op,history[i:]
                    self.table.setdefault(k,[0]*6)[label] += 1
                history = history[-5:]+((op,code),)
        if not self.table:
            raise ValueError('empty training data')
        index = {}
        for (symbol,history),row in self.table.items():
            idx = symbol,tuple(a for a,_ in history)
            index.setdefault(idx,[]).append((history,row))

        @lru_cache(maxsize=16384)
        def lookup(h,op):
            # Compatible full training prefixes are marginalised over
            # unknown statuses; matching operation types are still required.
            for i in range(len(h)+1):
                tail = h[i:]
                if all(code is not None for _,code in tail):
                    row = self.table.get((op,tail))
                    if row:
                        return tuple(row)
                    continue
                votes = [0]*6
                idx = op,tuple(a for a,_ in tail)
                for history,row in index.get(idx,()):
                    if all(a==b and (c is None or c==d)
                           for (a,c),(b,d) in zip(tail,history)):
                        for j,n in enumerate(row):
                            votes[j] += n
                if sum(votes):
                    return tuple(votes)
            return (0,)*6
        self.lookup = lookup


class Parallel:
    """The application exposes only server symbols and client callbacks.

    A missing callback code cannot select the true assignment. A recorded
    server status may constrain other callbacks but is not imputed as a
    client status in this experiment.
    """
    def __init__(self,step,counts,limit=512):
        if type(limit) is not int or limit<=0:
            raise ValueError('invalid pool limit')
        self.step = step
        self.lookup = counts.lookup
        self.pool = {((None,None),(EMPTY,EMPTY))}
        self.limit = limit
        self.overflow = False
        self.peak = 1

    def feed(self,lane,op,code,*,forget=False):
        _check_code(code)
        if type(forget) is not bool:
            raise ValueError('invalid flag')
        if lane is None:
            _check_op(op)
            if code is None or forget:
                raise ValueError('missing registration')
        elif type(lane) is not int or lane not in (0,1) or op is not None:
            raise ValueError('bad callback')
        if self.overflow:
            return None if lane is None else (ALL,)*len(METHODS)
        new,marks,histories = set(),set(),set()
        for wait,states in self.pool:
            if lane is None:
                for j,p in enumerate(wait):
                    if p is None:
                        new.add((insert(wait,j,(op,code)),states))
            else:
                pending = wait[lane]
                if pending is None or code is not None and pending[1]!=code:
                    continue
                h = states[lane]
                s,mark = self.step(h,pending[0],None if forget else code)
                marks.add(mark)
                histories.add((h[0],pending[0]))
                new.add((insert(wait,lane,None),insert(states,lane,s)))
        if not new:
            raise ValueError('impossible overlap or no matching callback')
        self.peak = max(self.peak,len(new))
        if len(new)>self.limit:
            self.overflow = True
            self.pool = set()
            return None if lane is None else (ALL,)*len(METHODS)
        self.pool = new
        if lane is None:
            return None
        votes = [0]*6
        for h,o in histories:
            row = self.lookup(h,o)
            for i,n in enumerate(row):
                votes[i] += n
        return (*resolve(tuple(sorted(marks))),maximum(votes) or ALL)

    def finish(self):
        if any(wait!=(None,None) for wait,_ in self.pool):
            raise ValueError('unresolved call')
