"""Compile the complete-observation part of the calibrated adjacent estimator.

Two failure-link automata store the longest supported operation/outcome
suffix and method suffix *per next operation*. The first stores one more
level when two distinct training lines agree below the support cutoff.
Incomplete input uses the exact ordinary search with the same histories.
"""
from collections import defaultdict, deque

from phase_request_adjacent_errors import Stream, m
from phase_request_calibrated import Contiguous, Calibrated, CalibratedStream, Filter


def _method(index):
    return 1 if m.GET & (1 << index) else 2


def _entries(groups, coarse):
    # The start token can only occur at the oldest position.
    layer = []
    line = 0
    for cohort, streams in enumerate(groups):
        for events in streams:
            suffix = b'\x00'
            for op, status, label in events:
                col = m._index(op)
                layer.append((suffix, col, label, cohort, 1 << line))
                symbol = _method(col) if coarse else 2+2*col+int(status==200)
                suffix = (suffix+bytes([symbol]))[-m.DEPTH:]
            line += 1
    previous = {}
    for depth in range(m.DEPTH+1):
        table = defaultdict(lambda: [0]*14)
        for history, col, label, cohort, bit in layer:
            key = history[-depth:] if depth else b'', col
            counts = table[key]
            counts[cohort*6+label] += 1
            counts[12+cohort] |= bit
        supported = {}
        for (h, col), counts in table.items():
            first, second = counts[:6], counts[6:12]
            both = [a+b for a,b in zip(first,second)]
            n = sum(both)
            if n >= m.SUPPORT:
                mask = m._mask(both) | m._leaders(first) | m._leaders(second)
                backed = (max(both)==n and counts[12].bit_count()>=2
                          and counts[13].bit_count()>=2)
                supported[h,col] = mask
                yield h, col, (mask, depth, int(backed) if coarse else 0)
            elif (not coarse and depth and max(both)==n and
                  (counts[12] | counts[13]).bit_count()>=2):
                # Longer unsupported suffixes never override this result.
                parent = previous[h[1:],col]
                bit = 1 << both.index(n)
                yield h, col, (parent | bit, depth-1, bit)
        if not supported or depth==m.DEPTH:
            return
        previous = supported
        layer = [v for v in layer if len(v[0])>depth
                 and (v[0][-depth:] if depth else b'',v[1]) in supported]


def _compile(groups, coarse):
    width = 3 if coarse else 2+2*len(m.OPS)
    edges = [[0]*width]
    labels = [[None]*len(m.OPS)]
    for h,col,value in _entries(groups,coarse):
        pos = 0
        for symbol in h:
            if not edges[pos][symbol]:
                edges[pos][symbol] = len(edges)
                edges.append([0]*width)
                labels.append([None]*len(m.OPS))
            pos = edges[pos][symbol]
        labels[pos][col] = value
    labels[0] = [v or (m.ALL,-1,0) for v in labels[0]]
    back = [0]*len(edges)
    queue = deque(i for i in edges[0] if i)
    while queue:
        pos = queue.popleft()
        parent = back[pos]
        labels[pos] = [v or backup for v,backup in zip(labels[pos],labels[parent])]
        for symbol,child in enumerate(edges[pos]):
            fallback = edges[parent][symbol]
            if child:
                back[child] = fallback
                queue.append(child)
            else:
                edges[pos][symbol] = fallback
    return tuple(map(tuple,edges)),tuple(map(tuple,labels))


class DualSuffix:
    """Same calibration keys and transition tables, with a new lookup only."""
    def __init__(self, first, second, calibration, errors):
        if type(calibration) is not Filter:
            raise ValueError('frozen calibration required')
        groups = tuple(tuple(tuple(tuple(row) for row in s) for s in g)
                       for g in (first,second))
        self.base = Calibrated(Contiguous(*groups),calibration)
        self.tables = errors.freeze()
        self.fast,self.exact = _compile(groups,False)
        self.slow,self.methods = _compile(groups,True)

    @classmethod
    def from_adjacent(cls, first, second, reference):
        """Compile only for the exact training cohorts of an Adjacent model."""
        from phase_request_adjacent_errors import Adjacent, Errors
        if type(reference) is not Adjacent:
            raise ValueError('adjacent reference required')
        instance = cls(first, second, reference._model.evidence, Errors())
        a = reference._model.base
        b = instance.base.base
        if (type(a) is not Contiguous or a._split != b._split or
                a._boundary.guard.sources != b._boundary.guard.sources or
                any(vars(x) != vars(y) for x,y in zip(a._boundary.model._indexes,
                     b._boundary.model._indexes,strict=True))):
            raise ValueError('training sets do not match')
        instance.tables = reference._tables
        return instance

    def stream(self):
        return Stream(_History(self),self.tables)


class _History(CalibratedStream):
    def __init__(self, model):
        super().__init__(model.base)
        self._compiled = model
        self._fine = model.fast[0][0]
        self._broad = model.slow[0][0]
        self._remaining = 0

    def issue(self, number, method, op):
        if self._pending is not None:
            raise ValueError('previous request still pending')
        if type(number) is not int or number < self._next:
            raise ValueError('invalid or repeated sequence number')
        group = m.choices(method, op)
        if op is None or self._remaining or number!=self._next:
            gap = number!=self._next
            answer = super().issue(number,method,op)
            if gap:
                self._remaining = m.DEPTH
            return answer
        model = self._compiled
        col = group.bit_length()-1
        base,depth,rare = model.exact[self._fine][col]
        if base.bit_count()>1 and depth>=0:
            witness,length,ok = model.methods[self._broad][col]
            if ok and length>depth and witness & base:
                proposal = witness | rare
                base = self._evidence.decide(base,proposal,op)
        self._pending = group
        self._next = number+1
        self._last = m.symbols(m.choices(method,None),None)
        return base

    def finish(self, status, *, confirmed=None):
        group = self._pending
        super().finish(status,confirmed=confirmed)
        actual = confirmed if confirmed is not None else group
        if status is None or actual.bit_count()!=1:
            self._remaining = m.DEPTH
            self._fine = self._broad = 0
            return
        col = actual.bit_length()-1
        model = self._compiled
        self._fine = model.fast[self._fine][2+2*col+int(status==200)]
        self._broad = model.slow[self._broad][_method(col)]
        if self._remaining:
            self._remaining -= 1
