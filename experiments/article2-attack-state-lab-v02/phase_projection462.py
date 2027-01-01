"""Passive prefix monitor and a local result-only policy. No I/O."""
from phase_retained462b import Ledger

SIGNALS = ('chain','direct','single')
RULES = ('open','deny','compute','compatible',*SIGNALS,'late')
RAW, COMPUTE, DENY = range(3)
ALL = 63


class Prior:
    """One trusted serial lane. Recreate on rebind. No label or clock input."""
    def __init__(self, retained):
        self.votes = retained
        self.log = Ledger()
        self.chain = self.direct = 0
        self.single = False

    def begin(self, op):
        h = self.log.begin(op)
        q = self.votes(h,op)
        if op=='G':
            self.chain = self.direct = 0
            self.single = False
        else:
            if self.chain < 3 and q == (1 << (self.chain+2)):
                self.chain += 1
            if q==16:
                self.single = True
            if self.direct==2 and op in ('H','J'):
                self.direct = 3
        return q

    def finish(self, status):
        op = self.log.pending
        self.log.finish(status)
        if self.direct==0 and (op,status)==('O',401):
            self.direct = 1
        elif self.direct==1 and (op,status)==('C',200):
            self.direct = 2

    def prepare(self):
        if self.log.pending is not None:
            raise ValueError('incomplete previous call')
        return (self.chain==3, self.direct==3, self.single)

    def estimate(self):
        if self.log.pending is not None:
            raise ValueError('incomplete previous call')
        return self.votes(self.log.prep,'R')


def action(rule, required, flags, phase):
    """Bits 1 and 2 mean that the first and second outputs require raw x."""
    if type(required) is not int or required not in range(4) or rule not in RULES:
        raise ValueError('invalid demand or rule')
    if rule=='open':
        return RAW
    if rule=='deny':
        return DENY
    if rule=='compute' or required==0:
        return COMPUTE
    if rule=='compatible':
        return RAW
    if rule=='late':
        if type(phase) is not int or phase not in range(1,ALL+1):
            raise ValueError('phase missing')
        go = phase==32
    else:
        if type(flags) is not tuple or len(flags)!=3 or any(type(x) is not bool for x in flags):
            raise ValueError('invalid signals')
        go = flags[SIGNALS.index(rule)]
    return COMPUTE if go else RAW
