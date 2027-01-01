"""Passive two-lane observer for the ordered Lab02 service log.

An opening on a retired instance ends without a check. Otherwise a matching
check must precede its terminal record. A nested check belongs to a peer call
inside a relay. Do not infer missing outcomes on an unmonitored stream.
"""
from phase_scope467 import ALPHABET, _check_code

# Each of two serial lanes is idle, holds one anonymous check or waits for
# the outer relay. Values are internal states, never observed response codes.
FREE, YES, NO, RELAY = range(4)
CODE = {FREE:409, YES:200, NO:401}


def _slots(line):
    if line is None:
        return (0,1)
    if type(line) is not int or line not in (0,1):
        raise ValueError('bad serial line')
    return (line,)


def _set(pair,i,v):
    return (pair[0],v) if i else (v,pair[1])


class Checks:
    """Track every feasible assignment up to the current terminal event.

    Only enable from a clean session boundary, with complete ordered
    delivery of anonymous checks and terminals. On a gap or impossible
    prefix stop inferring until a new instance starts. No retroactive edits.
    """
    def __init__(self, *, monitored=False):
        if type(monitored) is not bool:
            raise ValueError('monitor flag')
        self.states = frozenset({(FREE,FREE)}) if monitored else frozenset()

    def gap(self):
        self.states = frozenset()

    def check(self, success):
        if type(success) is not bool:
            raise ValueError('expected Boolean result')
        self.states = frozenset(_set(pair,i,YES if success else NO)
                                for pair in self.states for i in (0,1)
                                if pair[i]==FREE)

    def peer(self):
        """One completion of the nested opening. Peer reads have no check."""
        self.states = frozenset(_set(pair,i,RELAY)
                                for pair in self.states for i in (0,1)
                                if pair[i] in (YES,NO))

    def terminal(self,op,line=None):
        """Use strictly after issuing the estimate for this operation."""
        if type(op) is not str or op not in ALPHABET:
            raise ValueError('unknown operation')
        slots = _slots(line)
        if not self.states:
            return None
        if op!='O' and self.states=={(FREE,FREE)}:
            return None
        after, outcomes = set(),set()
        for pair in self.states:
            for i in slots:
                z = pair[i]
                if op=='O':
                    if z==RELAY:
                        continue
                    outcomes.add(CODE[z])
                elif z!=FREE and not (z==RELAY and op=='J'):
                    continue
                after.add(_set(pair,i,FREE))
        self.states = frozenset(after)
        return next(iter(outcomes)) if len(outcomes)==1 else None


class Filter:
    """Driver for the 469 machine with optional anonymous observations.

    The caller must report any gap before processing the affected terminal.
    Unassigned direct calls constrain the check log but have no lane estimate.
    """
    def __init__(self, machine, *, monitored=False, anonymous=False):
        if type(anonymous) is not bool:
            raise ValueError('anonymous flag')
        self.lanes = (machine.start(),machine.start())
        self.anonymous = anonymous
        self.checks = Checks(monitored=monitored)

    def begin(self, op, line):
        if line is None:
            raise ValueError('assignment required')
        return self.lanes[_slots(line)[0]].begin(op)

    def finish(self, line, code=None):
        if line is None:
            raise ValueError('assignment required')
        lane = self.lanes[_slots(line)[0]]
        op = lane.pending
        if op is None:
            raise ValueError('no active operation')
        _check_code(code)
        inferred = self.checks.terminal(op,None if self.anonymous else line)
        lane.finish(code if code is not None else inferred)
        return inferred
