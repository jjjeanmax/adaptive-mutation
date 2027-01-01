"""Event-based memory for completed operations outside a transfer sequence."""
from phase_neighbour455 import validate
from phase_marginal447 import maximum
from phase_request_graph402 import ALL

TRANSFER = frozenset('HJR')


class Memory:
    __slots__ = ('recent','prep')

    def __init__(self):
        self.recent = self.prep = ()

    def finish(self,op,status):
        step = ((op,status),)
        validate(step,op)
        self.recent = self.recent[-5:] + step
        if op not in TRANSFER:
            self.prep = step if op=='G' else self.prep[-2:] + step

    def context(self,op):
        return self.prep if op in TRANSFER else self.recent


def keys(h,op):
    validate(h,op)
    # An empty prefix and a genuine one-event prefix have dedicated bins.
    if len(h)<2:
        yield (op,h)
    else:
        for i in range(len(h)-1):
            yield (op,h[i:])


class Prefixes:
    def __init__(self, examples):
        table = {}
        for history,op,q in examples:
            if type(q) is not int or q not in range(6):
                raise ValueError('invalid phase')
            for key in keys(history,op):
                table.setdefault(key,[0]*6)[q] += 1
        self.votes = {}
        for key,row in table.items():
            self.votes[key] = maximum(row),2*row[5]>sum(row)
        if not table:
            raise ValueError('no training samples')

    def issue(self,h,op):
        for key in keys(h,op):
            if key in self.votes:
                return self.votes[key]
        return ALL,False
