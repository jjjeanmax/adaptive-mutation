"""One bit chosen before the next request, local counts at the reader.

The sender knows the preceding kind, last kind, and last completed status.
The receiver retains only the last kind and sees the next kind on arrival.
No wall clock, phase, session tag, or next result enters online inference.
"""
from collections import Counter, defaultdict

from phase_recency480c import winners
from phase_request_graph402 import _check_code
from phase_scope467 import ALPHABET, _fit, infer

RULES = ('last', 'code', 'older', 'full', 'bit', 'phase', 'counts')


def _op(op):
    if type(op) is not str or op not in ALPHABET:
        raise ValueError('bad kind')


def partition(rows):
    """Minimum empirical 0/1 error with side information (ties cost 1).

    Group by sender context. Each cell has counts for (next kind, target).
    Use Gray order and subtract updates from the complementary half.
    For equal objectives prefer the smallest integer assignment. Orient the
    first row to 0, so that each unordered split is considered exactly once.
    """
    keys = sorted(rows)
    if not keys or len(keys) > 18:
        raise ValueError('unsupported training alphabet')
    cells = sorted({col for row in rows.values() for col in row})
    if not cells or any(not row or any(type(n) is not int or n <= 0
                                       for n in row.values()) for row in rows.values()):
        raise ValueError('bad training counts')
    index = {x:i for i,x in enumerate(cells)}
    groups = defaultdict(list)
    for (op,q),j in index.items():
        groups[op].append(j)
    deltas = [[(index[col],n) for col,n in rows[k].items()] for k in keys]
    left = [0]*len(cells)
    right = [sum(rows[k].get(col,0) for k in keys) for col in cells]

    def hits(side):
        score = 0
        for js in groups.values():
            top = max(side[j] for j in js)
            if sum(side[j] == top for j in js) == 1:
                score += top
        return score

    best = (-1,0)
    old = 0
    for i in range(1 << (len(keys)-1)):
        mask = (i ^ (i >> 1)) << 1
        if mask:
            move = old ^ mask
            sign = 1 if mask & move else -1
            for j,n in deltas[move.bit_length()-1]:
                left[j] += sign*n
                right[j] -= sign*n
        best = max(best, (hits(left)+hits(right), -mask))
        old = mask
    table = {k:bool((-best[1]) & (1 << j)) for j,k in enumerate(keys)}
    return table, best[0]


def binary_first(row):
    """Choose routine versus the pooled five, then the active majority."""
    n = row.get(0,0)
    m = sum(row.values())-n
    if n > m:
        return 1
    return int(n == m) | winners({k:v for k,v in row.items() if k})


class PrefixBit:
    """Train once, then evaluate frozen tables in constant lookup time."""

    def __init__(self,lines):
        samples = []
        groups = defaultdict(lambda:defaultdict(Counter))
        lines = [list(line) for line in lines]
        for line in lines:
            older = last = ''
            previous = None
            for op,code,q in line:
                _op(op)
                _check_code(code)
                if code is None or type(q) is not int or not 0 <= q < 6:
                    raise ValueError('incomplete training')
                if last:
                    groups[last][older,previous][op,q] += 1
                samples.append((older,last,previous,op,q))
                older,last,previous = last,op,code
        if not groups:
            raise ValueError('need nonempty transitions')
        self.rows = {k:partition(v) for k,v in groups.items()}
        base = defaultdict(Counter)
        extra = defaultdict(Counter)
        for older,last,code,op,q in samples:
            base[last,op][q] += 1
            if last:
                bit = self.send(older,last,code)
                for key,val in (('code',code),('older',older),
                                ('full',(older,code)),('bit',bit)):
                    extra[key,last,val,op][q] += 1
        # Last hidden phase with an observed successor, pooled within each
        # message. Project once through the frozen 467 transition model.
        population = defaultdict(Counter)
        for line in lines:
            older = ''
            for last,code,q in line[:-1]:
                bit = self.send(older,last,code)
                population[last,bit][q,(last,code)] += 1
                older = last
        options = _fit(lines,False)[1]
        self.phase = {}
        for (last,bit),row in population.items():
            for op in sorted(ALPHABET):
                if ('bit',last,bit,op) in extra:
                    self.phase[last,bit,op] = infer(options,row,op,None)[1][0]
        self.base = {k:winners(row) for k,row in base.items()}
        self.extra = {k:(winners(row),binary_first(row)) for k,row in extra.items()}

    def send(self,older,last,code):
        if older != '':
            _op(older)
        _op(last)
        _check_code(code)
        if code is None or last not in self.rows:
            return None
        return self.rows[last][0].get((older,code))

    def receive(self,last,op,bit,*,binary=False):
        if last != '':
            _op(last)
        _op(op)
        if bit is not None and (type(bit) is not bool or not last):
            raise ValueError('invalid packet')
        fallback = self.base.get((last,op),63)
        return self.extra.get(('bit',last,bit,op),(fallback,fallback))[int(binary)]

    def transition(self,last,op,bit):
        base = self.receive(last,op,bit)
        return self.phase.get((last,bit,op),base)

    def frequencies(self,older,last,code,op):
        if older != '':
            _op(older)
        if last != '':
            _op(last)
        _op(op)
        _check_code(code)
        base = self.base.get((last,op),63)
        def one(kind,val):
            return self.extra.get((kind,last,val,op),(base,base))[0]
        return (base, one('code',code), one('older',older),
                one('full',(older,code)) if code is not None else base)
