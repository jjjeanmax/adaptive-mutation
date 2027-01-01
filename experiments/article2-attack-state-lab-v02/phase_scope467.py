"""Split collection and member reads before admission on a serial line.

The service supplies the canonical route. Only a symbol reaches the model.
Training labels are used to estimate transitions, never to reset a running
filter. The direct control retains only the last completed symbol and code.
"""
from collections import Counter, defaultdict
from functools import lru_cache

from phase_finite464f import _grid
from phase_inline466d import Inline
from phase_preflight464e import infer
from phase_request_graph402 import OPS, _check_code, _check_op


ALPHABET = OPS | {'L'}


def refine(op, path):
    """Reject ambiguous C inputs instead of treating them as a known route."""
    _check_op(op)
    if op != 'C':
        return op
    if type(path) is str:
        if path == '/items':
            return 'L'
        if path.startswith('/items/'):
            part = path[len('/items/'):]
            if (part and part not in ('.', '..') and part.isprintable()
                    and not any(ch.isspace() or ch in '/?#%\\' for ch in part)):
                return 'C'
    raise ValueError('canonical collection or member path required')


def _law(counts):
    total = sum(counts.values())
    return {k: v / total for k, v in counts.items()}


def _fit(lines, direct):
    # 464d edge counts, plus 466b within-phase and between-phase measures.
    # A direct source vertex is (op, code), a phase source is (q, (op, code)).
    edges = defaultdict(Counter)
    marginal = Counter()
    visits = defaultdict(Counter)
    starts = Counter()
    exits = defaultdict(Counter)
    following = defaultdict(Counter)
    codes = {op: set() for op in ALPHABET}
    for line in lines:
        previous = last_q = None
        seen = set()
        for op, code, q in line:
            _check_code(code)
            if (type(op) is not str or op not in ALPHABET or code is None
                    or type(q) is not int or q not in range(6)):
                raise ValueError('incomplete training symbol or label')
            codes[op].add(code)
            token = op, code
            z = q, token
            marginal[z] += 1
            edge = previous, z
            if edge not in seen:
                edges[previous][z] += 1
                seen.add(edge)
            if not direct:
                visits[q][z] += 1
                if last_q is None:
                    starts[q] += 1
                elif q != last_q:
                    exits[last_q][q] += 1
                else:
                    following[previous][z] += 1
            if q != last_q:
                seen.clear()
            previous = token if direct else z
            last_q = q
    if not marginal:
        raise ValueError('empty training set')

    prior = _law(marginal)
    if direct:
        # Match the order of Reduced over completed codes and tied targets.
        vertices = sorted(prior, key=lambda z: z[1])
    else:
        vertices = sorted(prior, key=lambda z: (z[1], z[0]))
        phases = sorted(visits)
        initial = _law({q: starts[q] + 1 / len(phases) for q in phases})
        visit = {q: _law(visits[q]) for q in phases}
        targets = {}
        for q in phases:
            reset = _law({r: initial[r] for r in phases if r != q})
            targets[q] = _law({r: exits[q][r] + reset[r] for r in reset})

    @lru_cache(maxsize=8192)
    def options(v, op, code):
        counts = edges.get(v, {})
        n = sum(counts.values())
        if not direct and v is not None:
            q = v[0]
            within = _law({z: following[v][z] + visit[q][z] for z in visit[q]})
        answer = []
        for z in vertices:
            r, token = z
            if token[0] != op or (code is not None and token[1] != code):
                continue
            weight = .98 * counts.get(z, 0) / n + .02 * prior[z] if n else prior[z]
            if not direct:
                if v is None:
                    cut = initial[r] * visit[r][z]
                elif r == q:
                    cut = within[z] * (.75 if targets[q] else 1.)
                else:
                    cut = .25 * targets[q][r] * visit[r][z]
                weight = .5 * (weight + cut)
            answer.append((token if direct else z, r, weight))
        return tuple(answer)
    return codes, options


def build(lines, *, direct=False):
    """Compile the reachable D=64 states. No service metadata enters a row."""
    if type(direct) is not bool:
        raise ValueError('invalid control')
    codes, options = _fit(lines, direct)
    pending = []
    states = {}

    def intern(weights):
        key = _grid(weights, 64)
        if key not in states:
            if len(states) >= 8192:
                raise ValueError('state budget exceeded')
            states[key] = {}
            pending.append(key)
        return states[key]

    first = intern({None: 1.0})
    for key in pending:
        distribution = {v: n / 64 for v, n in key}
        for op in sorted(ALPHABET):
            _, report = infer(options, distribution, op, None)
            following = {}
            for code in sorted(codes[op]):
                weights, _ = infer(options, distribution, op, code)
                following[code] = intern(weights)
            states[key][op] = report[0], following
    return first, len(states)


class Scoped(Inline):
    """Use Inline's completion, cancellation on missing code and close rules."""
    __slots__ = ()

    def accept(self, op):
        if type(op) is not str or op not in ALPHABET:
            raise ValueError('unknown request symbol')
        if self.closed or self.active is not None:
            raise ValueError('closed or busy lane')
        self.serial += 1
        self.active = (self.serial, op)
        if self.row is None:
            return self.active, 63
        mask, self.next_by_code = self.row[op]
        return self.active, mask
