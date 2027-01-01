"""Passive inference on a serial task when codes, but not operations, can disappear.

Each labelled training position is counted once per visibility pattern. This
marginalization assumes visibility does not provide additional information about
the phase given the observations. Unseen keys have no single-phase decision.
"""
from collections import defaultdict
from itertools import product
from types import MappingProxyType

from phase_request_graph402 import _check_op, _check_code
from phase_short_memory424 import ShortMemory


class Marginal:
    def __init__(self, lines):
        counts = defaultdict(lambda: [0]*6)
        total = [0]*6
        for line in lines:
            history = ()
            for op,code,q in line:
                _check_op(op)
                _check_code(code)
                if code is None or type(q) is not int or q not in range(6):
                    raise ValueError('incomplete training event')
                total[q] += 1
                choices = [((a,s),(a,None)) for a,s in history]
                for past in product(*choices):
                    counts[past,op][q] += 1
                history = (*history,(op,code))[-3:]
        if not sum(total):
            raise ValueError('empty training set')
        self.size = sum(total)
        self.prior = tuple(n/self.size for n in total)
        table = {}
        for key,row in counts.items():
            n = sum(row)
            table[key] = tuple((c+p)/(n+1) for c,p in zip(row,self.prior))
        self.table = MappingProxyType(table)

    def policy(self, threshold=0.0):
        """New cursor per task. Missing operations require discarding the cursor."""
        if type(threshold) not in (int,float) or not 0 <= threshold <= 1:
            raise ValueError('invalid threshold')
        return ShortMemory(3,{k:1 << max(range(6),key=p.__getitem__)
                              for k,p in self.table.items() if max(p)>=threshold})
