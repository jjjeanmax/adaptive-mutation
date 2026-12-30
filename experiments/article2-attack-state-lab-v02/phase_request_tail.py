"""One projection per query after selecting supported depth by intersections.

The compiled front is unchanged. For the residual path, concatenate the
training bit vectors for each current operation group. Never mix depths
when pooling. The second-source and individual line keys stay separate.
"""
from functools import lru_cache

from phase_request_front import Front, _KEYS, _SYMBOLS, m


class _Column:
    def __init__(self, base, sources, group):
        ids = tuple(m._members(group))
        data = [base._indexes[i] for i in ids]
        self.lines = tuple(s for i in ids for s in sources[i])
        self.full = (1 << len(self.lines))-1

        def join(parts):
            bits = 0
            for i, part in zip(reversed(ids), reversed(parts)):
                bits = (bits << len(sources[i])) | part
            return bits

        self.second = join([ds.second for ds in data])
        self.labels = tuple(join([ds.labels[q] for ds in data]) for q in range(6))
        self.raw = tuple(tuple(join([ds.columns[d][sym] for ds in data])
                               for sym in range(2+2*len(m.OPS))) for d in range(m.DEPTH))
        self.compatible = {s:tuple(m._compatible(raw,s) for raw in self.raw) for s in _SYMBOLS}
        self.mass = lru_cache(1024)(self._mass)
        self.rare = lru_cache(1024)(self._rare)

    def _mass(self, bits):
        first = m._frequent(bits,self.labels)
        second = m._frequent(bits & self.second,self.labels)
        own = [a-b for a,b in zip(first,second)]
        return m._mask(first) | m._leaders(own) | m._leaders(second)

    def _rare(self, bits):
        if bits.bit_count()<2:
            return 0
        for q,label in enumerate(self.labels):
            if bits & label == bits:
                it = m._members(bits)
                line = self.lines[next(it)]
                return (1<<q) if any(self.lines[j]!=line for j in it) else 0
        return 0

    def project(self, history):
        if len(self.lines) < m.SUPPORT:
            return m.ALL,m.ALL
        current = self.full
        alt = 0
        for i,sym in enumerate(history):
            col = self.compatible.get(sym)
            nxt = current & (col[i] if col else m._compatible(self.raw[i],sym))
            if nxt.bit_count()<m.SUPPORT:
                if nxt:
                    alt = self.rare(nxt)
                break
            current = nxt
        mask = self.mass(current)
        return mask, mask | alt


class _Tail:
    def __init__(self, base):
        self.by_op = {g:_Column(base.base,base.sources,g) for g in _KEYS}
        self.lookup = lru_cache(8192)(self._project)

    def _project(self, group, history):
        return self.by_op[group].project(history)

    def cache_clear(self):
        self.lookup.cache_clear()
        for col in self.by_op.values():
            col.mass.cache_clear()
            col.rare.cache_clear()


class Tail(Front):
    def __init__(self, first, second, *, limit=1024):
        super().__init__(first,second,limit=limit)
        self.guard = _Tail(self.guard)
