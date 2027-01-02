"""Reachable product of the two serial 484C transducers, without new inputs.

Observer output depends only on the current symbol, the two states before
that symbol and the preceding completion, if unique. The next states do
not depend on the override. A lane is private to one serial enrollment.
"""
from phase_scope467 import ALPHABET
from phase_request_graph402 import _check_code


def _check(ok):
    if not ok:
        raise ValueError('inconsistent product transducer')


def _minimize(rows, alphabet):
    """Refine the partition by output and destination class on every symbol."""
    _check(bool(rows))
    for row in rows:
        _check(row.keys()==set(alphabet))
        for target,mask in row.values():
            _check(type(target) is int and 0<=target<len(rows)
                   and type(mask) is int and 0<mask<64)
    groups = [0]*len(rows)
    while True:
        ranks = {}
        new = []
        for row in rows:
            key = tuple((groups[row[o][0]],row[o][1]) for o in alphabet)
            new.append(ranks.setdefault(key,len(ranks)))
        if new==groups:
            break
        groups = new
    reduced = [None]*len(ranks)
    for i,group in enumerate(groups):
        if reduced[group] is None:
            reduced[group] = {o:(groups[j],v) for o,(j,v) in rows[i].items()}
    return tuple(groups), reduced


def _verify_classes(rows, groups, alphabet, count):
    """Every original row must agree with its representative after projection."""
    _check(len(groups)==len(rows) and groups[0]==0 and set(groups)==set(range(count)))
    representatives = [None]*count
    for i,row in enumerate(rows):
        _check(row.keys()==set(alphabet))
        projected = {}
        for op,(target,v) in row.items():
            _check(type(target) is int and 0<=target<len(groups)
                   and type(v) is int and 0<v<64)
            projected[op] = groups[target],v
        k = groups[i]
        if representatives[k] is None:
            representatives[k] = projected
        else:
            _check(representatives[k]==projected)
    return representatives


class Product:
    """table[cursor][op] -> (new cursor, direct says q0, four-mask choices).

    Index the choices by 0 (unmodified), 1 (q0) or 2 (q1). The latter two
    are precisely the notice masks learned by the frozen model of 484.
    """
    def __init__(self,model):
        _check(bool(model.phase) and bool(model.direct))
        self.alphabet = tuple(sorted(model.phase[0]))
        _check(bool(self.alphabet) and all(type(o) is str and o in ALPHABET
                                          for o in self.alphabet))
        self.maps = ({},{})
        for (code,normal),mask in model.map.items():
            _check_code(code)
            _check(code is not None and type(normal) is bool
                   and type(mask) is int and mask in (1,2))
            self.maps[normal][code] = mask
        self._p,phase = _minimize(model.phase,self.alphabet)
        self._d,direct = _minimize(model.direct,self.alphabet)
        self.phase_count,self.direct_count = len(phase),len(direct)
        pairs = [(0,0)]
        index = {pairs[0]:0}
        cells = {}
        self.table = []
        for i,j in pairs:
            row = {}
            for op in self.alphabet:
                a,p = phase[i][op]
                b,d = direct[j][op]
                nxt = (a,b)
                if nxt not in index:
                    index[nxt] = len(pairs)
                    pairs.append(nxt)
                k = index[nxt]
                key = (k,p,d)
                if key not in cells:
                    choices = ((p,d,p,d),(p,d,1,1),(p,d,2,2))
                    cells[key] = (k,d==1,choices)
                row[op] = cells[key]
            self.table.append(row)
        self.unique = len(cells)
        self._pairs = tuple(pairs)

    def verify(self,model):
        """Check both projections and all reachable transitions before use.

        Induction starts at (0,0). Agreement on outputs, the next pair and
        the direct flag preserves agreement after any sequence. Exhausting
        the notice maps also covers arbitrary valid non-triggering codes.
        """
        p = _verify_classes(model.phase,self._p,self.alphabet,self.phase_count)
        d = _verify_classes(model.direct,self._d,self.alphabet,self.direct_count)
        codes = (None,0,*range(100,600))
        for normal in (False,True):
            for code in codes:
                _check(model.map.get((code,normal),0)==self.maps[normal].get(code,0))
        _check(len(self._pairs)==len(self.table) and self._pairs[0]==(0,0))
        seen = {0}
        unique = set()
        for cursor,(i,j) in enumerate(self._pairs):
            row = self.table[cursor]
            _check(cursor in seen and row.keys()==set(self.alphabet))
            for op,(target,normal,choices) in row.items():
                a,x = p[i][op]
                b,y = d[j][op]
                _check(type(target) is int and 0<=target<len(self.table)
                       and self._pairs[target]==(a,b) and normal is (y==1))
                _check(choices==tuple((x,y,k or x,k or y) for k in (0,1,2)))
                unique.add((target,x,y))
                seen.add(target)
        _check(len(unique)==self.unique and len(set(self._pairs))==len(self.table))
        return len(self.table)*len(self.alphabet)

    def start(self):
        return Stream(self)


class Stream:
    __slots__ = ('table','maps','cursor','pending','override')

    def __init__(self,product):
        self.table = product.table
        self.maps = product.maps
        self.cursor = self.override = 0
        self.pending = None

    def completed(self,status):
        _check_code(status)
        # No request yet or a second (possibly identical) receipt.
        if self.pending is None:
            self.override = 0
        else:
            self.override = self.pending.get(status,0)
            self.pending = None

    def request(self,op):
        if type(op) is not str or op not in ALPHABET:
            raise ValueError('bad operation')
        self.cursor,normal,choices = self.table[self.cursor][op]
        self.pending = self.maps[normal]
        answer = choices[self.override]
        self.override = 0
        return answer
