"""Finite registered numeric outputs. Experimental q0/q5 gate for one read.

The service knows the complete tables, never the current input at planning
time. Class ids have meaning only together with the public lookup table.
"""
from dataclasses import dataclass

ROUTINE, COLLECT, BOTH = 1, 32, 33


@dataclass(frozen=True)
class Job:
    generation: int
    allowed: tuple
    requested: tuple
    known: tuple

    def __post_init__(self):
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('bad generation')
        tables = self.allowed, self.requested, self.known
        if any(type(t) is not tuple or not t for t in tables):
            raise ValueError('empty or mutable program')
        if len(set(map(len, tables))) != 1:
            raise ValueError('incompatible domains')
        if any(type(n) is not int for t in tables for n in t):
            raise ValueError('values must be integers')


def direct(job):
    """Quadratic reference. Can the request distinguish equal approved results?"""
    for i, a in enumerate(job.allowed):
        for j in range(i):
            if (a == job.allowed[j] and job.known[i] == job.known[j]
                    and job.requested[i] != job.requested[j]):
                return True
    return False


def common(job):
    """Finest result determined by either table conditional on prior knowledge."""
    n = len(job.allowed)
    parent = list(range(n))
    weight = [1] * n

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    extra = False
    for table in (job.allowed, job.requested):
        first = {}
        for i, key in enumerate(zip(job.known, table)):
            j = first.setdefault(key, i)
            if job.requested[i] != job.requested[j]:
                extra = True
            a, b = root(i), root(j)
            if a != b:
                if weight[a] < weight[b]:
                    a, b = b, a
                parent[b] = a
                weight[a] += weight[b]
    # Canonical token is the smallest domain index in each component.
    tokens = {}
    return extra, tuple(tokens.setdefault(root(i), i) for i in range(n))


@dataclass(frozen=True)
class Gate:
    job: Job | None
    mask: int | None
    mode: str
    tokens: tuple = ()


def prepare(rule, job, previous=None):
    if rule in ('open', 'copy'):
        return Gate(job, None, 'pass')
    if rule == 'approved':
        return Gate(job, None, 'allowed')
    if rule in ('history', 'joint') and previous not in (ROUTINE, COLLECT, BOTH):
        raise ValueError('requires an R-compatible history')
    if rule == 'history':
        return Gate(job, previous, 'pass' if previous == ROUTINE else 'stop')
    if rule not in ('size', 'stale', 'direct', 'common', 'phase', 'joint'):
        raise ValueError('unknown decision')
    if job is None:
        return Gate(None, None if rule == 'common' else BOTH, 'stop')
    if rule == 'size':
        extra = (len(set(zip(job.known, job.requested))) >
                 len(set(zip(job.known, job.allowed))))
    elif rule in ('direct', 'stale'):
        extra = direct(job)
    else:
        extra, tokens = common(job)
        if rule == 'common':
            return Gate(job, None, 'filter', tokens)
        mask = COLLECT if extra else ROUTINE
        if rule == 'joint' and previous != mask:
            mask = BOTH
        if mask == ROUTINE:
            return Gate(job, mask, 'pass')
        return Gate(job, mask, 'filter', tokens)
    return Gate(job, COLLECT if extra else ROUTINE, 'stop' if extra else 'pass')


def bind(rule, gate, live, visible, previous=None):
    """The service pins an immutable snapshot, including the side table."""
    if rule in ('open', 'copy', 'approved', 'history', 'stale'):
        return gate
    if not visible:
        return prepare(rule, None, previous)
    if gate.job is not live:
        return prepare(rule, live, previous)
    return gate
