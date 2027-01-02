"""Condition a serial observer on empirically supported service discontinuities.

Use an exceptional code only after completion on the same feasible line.
There is no rule turning a completed task into phase zero.
"""
from collections import defaultdict
from functools import lru_cache


class Exceptions:
    """Training folds must be independent inputs to the support check."""
    def __init__(self, folds, code=409):
        if type(code) is not int or len(folds)<2:
            raise ValueError('need an integer status and at least two folds')
        self.code = code
        cases = []
        self.by_op = defaultdict(int)
        self.allowed = defaultdict(int)
        for lines in folds:
            targets = defaultdict(int)
            for line in lines:
                prev = None
                for op,k,q in line:
                    if type(q) is not int or q not in range(6):
                        raise ValueError('invalid label')
                    self.allowed[op] |= 1<<q
                    if prev is not None and prev[1]==code:
                        targets[bool(prev[2])] |= 1<<q
                        self.by_op[prev[0]] |= 1<<q
                    prev = op,k,q
            cases.append(targets)
        self.after = {}
        for active in (False,True):
            labels = {row[active] for row in cases}
            if len(labels)==1:
                mask = labels.pop()
                if mask.bit_count()==1:
                    self.after[active] = mask

    def following(self, op, mask, mode):
        if mode=='previous_op':
            result = self.by_op.get(op,0)
            return result if result.bit_count()==1 else 0
        if mode=='restart':
            return self.after.get(True,0)
        if mask!=1 and mask&1:
            return 0
        return self.after.get(mask!=1,0)


class Transfer:
    """Lazily compiled product of the frozen table and a one-step guard.

    State 0 is the original start. The next mask and branch are fixed for
    every code *before* that code is known.
    """
    MODES=('carry','output','union','previous_op','restart')

    def __init__(self, machine, law, mode='carry'):
        if mode not in self.MODES:
            raise ValueError('invalid rule')
        self.base = machine.rows
        self.law, self.mode = law, mode
        self.rows = self
        self._get = lru_cache(maxsize=16384)(self._row)

    def __getitem__(self, state):
        return self._get(state)

    def _row(self, state):
        base,signal = divmod(state,64)
        out = {}
        for op,(raw,links) in self.base[base].items():
            mask = raw
            if signal and self.law.allowed.get(op,0)&signal:
                mask = signal | raw if self.mode=='union' else signal
            destinations = {}
            for k in links.keys() | {self.law.code}:
                prior = mask if self.mode=='carry' else raw
                hint = self.law.following(op,prior,self.mode) if k==self.law.code else 0
                # Continue the original trajectory except on a supported
                # return to routine work. Restart at this symbol only if
                # the initial prediction is itself compatible with it.
                use = links
                if self.mode=='carry' and signal==mask==1 and self.base[0][op][0]==1:
                    use = self.base[0][op][1]
                destinations[k] = 64*use.get(k,0)+hint
            out[op] = mask,destinations
        return out
