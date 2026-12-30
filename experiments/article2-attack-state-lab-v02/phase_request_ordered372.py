"""Monotone, regularized event risk. A score, never a phase or authorization."""


class Sequence:
    """Track only symbols, no response codes, clocks, line ID, or stage labels."""
    def __init__(self):
        self.depth = 0
        self._active = False
        self._last = None

    def observe(self, op):
        if op is not None and (type(op) is not str or op not in tuple('GDCXOHJR')):
            raise ValueError('bad operation')
        signal = self._active and op=='G' and self._last in ('D','C','X')
        if op=='G':
            self.depth = self.depth+1 if signal else 0
            self._active = True
        elif op not in ('D','C','X'):
            self._active = False
            self.depth = 0
        self._last = op
        return self.depth if signal else None


def ordered_risk(table):
    if len(table)!=32:
        raise ValueError('expected 32 cells')
    for yes,n in table:
        if type(yes) is not int or type(n) is not int or not 0<=yes<=n:
            raise ValueError('invalid support')
    y,n = map(sum,zip(*table))
    if not n:
        raise ValueError('no observations')
    prior = (y+1)/(n+2)
    last = max(i for i,(_,size) in enumerate(table) if size)
    pool = []
    for yes,size in table[:last+1]:
        pool.append((yes+32*prior,size+32,1))
        while len(pool)>1:
            a,b,c = pool[-2]
            x,y,z = pool[-1]
            if a*y<=b*x:
                break
            pool[-2:] = [(a+x,b+y,c+z)]
    values = tuple(a/b for a,b,width in pool for _ in range(width))
    return values+(values[-1],)*(32-len(values))
