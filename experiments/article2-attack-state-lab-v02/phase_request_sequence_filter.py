"""Passive sequential inference for up to two anonymous serial task histories.

The caller supplies histories of *earlier* closed groups. A task may have
several feasible histories. No action or completion is inferred from silence.
"""
from functools import lru_cache
from itertools import product

from phase_request_handler_history import COUNT, HandlerPhase, signature
from phase_request_return_rank import supported, select
from phase_request_two_lines import ALL, DEPTH, GAP, METHOD, SCALE

STATES = range(6)
START = 6
ARMS = ('tree', 'sequential', 'phase_only', 'owner_only', 'current_only', 'no_results')
# (method, operation family, change of service, event status
# when the event becomes history). Zero family and status denote missing data.
# The learned alphabet contains only observed-service events, with known status.
LETTERS = tuple(product(range(2), range(1, COUNT), range(2), (1, 2)))


def previous(h, at):
    if h is None:
        return None
    if h.pending:
        return None
    if not h.history or at - h.last > GAP:
        return ()
    if h.last >= at:
        raise ValueError('only earlier committed history is admissible')
    return h.history[-DEPTH:]


def encode(last, method, site, kind, status):
    if (type(site) is not int or site < 0 or type(kind) is not int or not 0 <= kind < COUNT
            or type(method) is not int or method not in (0, 1)
            or type(status) is not int or status not in (0, 1, 2)):
        raise ValueError('bad observation')
    return method, kind, int(last is not None and last != site), status


def quantize(weights):
    mass = sum(weights)
    values = [round(x*SCALE/mass) for x in weights]
    values[values.index(max(values))] += SCALE - sum(values)
    return tuple(values)


class Filter:
    """Forward recursion over (previous phase, next phase, event).

    Add one half-count per transition. Distribute that mass using
    the target phase's emission frequencies with uniform pseudocounts.
    """
    def __init__(self, counts):
        full = {}
        for r in counts:
            if len(r) != 7 or any(type(x) is not int for x in r):
                raise ValueError('invalid observation count')
            i, j, *symbol, n = r
            key = i, j, tuple(symbol)
            if (not 0 <= i <= START or j not in STATES or key in full
                    or tuple(symbol) not in LETTERS or n <= 0):
                raise ValueError('invalid transition')
            full[key] = n
        if not full:
            raise ValueError('empty training sample')
        per_phase = {(j,x):sum(full.get((i,j,x),0) for i in range(7)) for j in STATES
                     for x in LETTERS}
        totals = [sum(per_phase[j,x] for x in LETTERS) for j in STATES]
        matrix = {}
        for i in range(7):
            size = sum(n for (a,_,_),n in full.items() if a == i)
            for x in LETTERS:
                row = []
                for j in STATES:
                    prior = (per_phase[j,x] + 1)/(totals[j]+len(LETTERS))
                    row.append((full.get((i,j,x),0) + prior/2)/(size+3))
                matrix[i,x] = tuple(row)
        self.counts = sum(totals)

        @lru_cache(maxsize=256)
        def emission(x):
            verb, op, changed, status = x
            matches = [z for z in LETTERS if z[0] == verb and z[2] == changed
                       and (not op or z[1] == op) and (not status or z[3] == status)]
            if not matches:
                raise ValueError('invalid event')
            return tuple(tuple(sum(matrix[i,z][j] for z in matches) for j in STATES)
                         for i in range(7))

        @lru_cache(maxsize=32768)
        def update(prefix):
            if not prefix:
                return None
            if len(prefix) > DEPTH+1:
                raise ValueError('unbounded history')
            before = update(prefix[:-1])
            rows = emission(prefix[-1])
            if before is None:
                unscaled = rows[START]
            else:
                p = before[0]
                unscaled = tuple(sum(p[i]*rows[i][j] for i in STATES) for j in STATES)
            evidence = sum(unscaled)
            return tuple(x/evidence for x in unscaled), evidence

        self.forward = update
        self.emission = emission

    def begin(self, history, verb, site, kind, *, results=True):
        if len(history) > DEPTH or type(verb) is not str or verb not in METHOD:
            raise ValueError('invalid history or method')
        last = None
        prefix = []
        for v, code, target in history:
            prev, k = divmod(target, COUNT)
            prefix.append(encode(last, v, prev, k, code if results else 0))
            last = prev
        prefix.append(encode(last, METHOD[verb], site, kind, 0))
        return self.forward(tuple(prefix))


class Estimator:
    """Compare the two factors without pruning candidate task assignments."""
    def __init__(self, counts, baseline):
        self.model = Filter(counts)
        self.prior = HandlerPhase(baseline)
        self._one = lru_cache(maxsize=16384)(self._score)

    def _score(self, histories, verb, service, kind):
        active = [h for h in histories if h is not None]
        if not active:
            return None
        x = [signature(h,verb,service,kind) for h in active]
        if not kind and any(not supported(t) for t in x):
            return None
        base = [self.prior.phase(v) for v in x]
        seq = [self.model.begin(h,verb,service,kind) for h in active]
        muted = [self.model.begin(h,verb,service,kind,results=False) for h in active]
        naive = self.model.begin((),verb,service,kind)[0]
        if len(x)==1:
            return (base[0], quantize(seq[0][0]), quantize(seq[0][0]), base[0],
                    quantize(naive), quantize(muted[0][0]))
        if len(x)!=2:
            raise ValueError('at most two histories')
        a,b = x
        w = self.prior.owner(a+b)[1] + self.prior.owner(b+a)[0]
        tree = tuple((v*w + u*(2*SCALE-w))//(2*SCALE)
                     for v,u in zip(*base,strict=True))

        def mix(pair, weights):
            left, right = weights
            return quantize([v*left + u*right for v,u in zip(*pair,strict=True)])
        phases, evidence = zip(*seq,strict=True)
        other, silent = zip(*muted,strict=True)
        return (tree, mix(phases,evidence), mix(phases,(w,2*SCALE-w)),
                mix(base,evidence), quantize(naive), mix(other,silent))

    def scores(self, choices, verb, service, kind):
        """No unique distribution is assumed across feasible histories."""
        unknown = ()
        if not choices:
            return unknown
        scores = []
        for pair in choices:
            if not 1 <= len(pair) <= 2:
                return unknown
            values = self._one(pair,verb,service,kind)
            if values is None:
                return unknown
            scores.append(values)
        return tuple(zip(*scores,strict=True))

    def issue(self, choices, verb, service, kind):
        """One six-phase mask per model and threshold, including missing input."""
        return masks(self.scores(choices, verb, service, kind))


def masks(scores):
    if not scores:
        return (ALL,)*(2*len(ARMS))
    return tuple(select(rows,t) for rows in scores for t in (81,50))
