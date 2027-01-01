"""Passive diagnostic of the use of two identical results by a bound recipient.

The six indices describe a closed laboratory analogue only. No privileges or
response actions. The actor's intention cannot be inferred from data flow.
Numbers 1..5 identify possible kinds of extra use, bit 0 means no extra use.
"""

ALL = 63
# Read from the observed inputs of an installed arithmetic program.
# Two input ports and one or two terminal values.
# Each output row is consumed separately. Do not cancel across recipients.


def _product(row, matrix):
    if (type(row) is not tuple or len(row)!=len(matrix)
            or any(type(v) is not int or abs(v)>1024 for v in row)):
        raise ValueError('invalid integer program')
    return tuple(sum(a*b for a,b in zip(row,col)) for col in zip(*matrix,strict=True))


def _pair(x):
    return type(x) is tuple and len(x)==2 and all(type(v) is int and abs(v)<=1024 for v in x)


def _effect(tag, rows, mode):
    if (type(tag) is not tuple or len(tag)!=3
            or any(type(v) is not bool for v in tag)):
        raise ValueError('invalid recipient facts')
    opened, remote, retains = tag
    if mode=='probe':
        def evaluate(x,y):
            intermediate = [a*x+b*y for a,b in rows[0]]
            return tuple(sum(a*b for a,b in zip(row,intermediate)) for row in rows[1])
        zero = evaluate(0,0)
        active = evaluate(1,0)!=zero, evaluate(0,1)!=zero
    elif mode=='structural':
        active = tuple(any(any(a*b for a,b in zip(r,c)) for r in rows[1])
                       for c in zip(*rows[0]))
    else:
        active = tuple(any(column) for column in zip(*(_product(r,rows[0]) for r in rows[1])))
    # Inventory entry, conditional flag, relation, other zone, or stored value.
    # These are defined by the effects of the installed sink contract.
    if remote:
        event = 4
    elif retains:
        event = 5
    elif len(rows[1])==2:
        event = 3 if opened else 1
    else:
        event = 2
    return tuple((1<<event) if used else 1 for used in active)


class Intake:
    """One current immutable binding per serial assignment pair.

    Generation changes with every registration even if the worker repeats.
    Both client histories are outside this module. Lost coefficients can be
    supplied as a finite tuple of alternatives by a trusted observation layer.
    """
    def __init__(self):
        self._binding = None
        self._answer = (ALL,ALL)

    def bind(self,tasks,epoch):
        if (type(tasks) is not tuple or len(tasks)!=2
                or any(type(t) is not int or t<1 for t in tasks) or tasks[0]==tasks[1]
                or type(epoch) is not int or epoch<1
                or (self._binding and epoch<=self._binding[1])):
            raise ValueError('non-monotone registration')
        self._binding = (tasks,epoch)
        self._answer = (ALL,ALL)

    def consume(self,tasks,epoch,programs,*,mode='linear'):
        if (self._binding is None or type(tasks) is not tuple
                or any(type(v) is not int for v in tasks) or type(epoch) is not int
                or self._binding != (tasks,epoch)):
            return False
        if mode not in ('linear','structural','probe'):
            raise ValueError('undefined projection')
        if type(programs) is not tuple or len(programs)>16:
            raise ValueError('expected a bounded tuple')
        out = [0,0]
        for item in programs:
            if type(item) is not tuple or len(item)!=3:
                raise ValueError('expected recipient and two stages')
            tag,first,last = item
            if (type(first) is not tuple or not 1<=len(first)<=8 or not all(map(_pair,first))
                or type(last) is not tuple or len(last) not in (1,2)):
                raise ValueError('invalid shape')
            if not all(type(r) is tuple and len(r)==len(first)
                       and all(type(a) is int and abs(a)<=1024 for a in r) for r in last):
                raise ValueError('invalid terminal form')
            for i,mask in enumerate(_effect(tag,(first,last),mode)):
                out[i] |= mask
        self._answer = tuple(out) if programs else (ALL,ALL)
        return True

    def answers(self):
        return self._answer
