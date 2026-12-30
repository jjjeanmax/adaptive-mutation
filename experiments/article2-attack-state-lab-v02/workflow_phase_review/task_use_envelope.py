"""Passive diagnostic of the possible recipients of ONE version of a result.

The caller authenticates the result ledger, frozen queue and directory. A
positive commitment means that the entire block WILL reach the receiver.
An ordinary prepared write alone is always optional. All subsets of optional
blocks may abort, in original block order. The closure claim must cover every
delivery through the horizon, not just the current contents of a live queue.
No inference of malicious intent from a destination identifier.
"""
from dataclasses import dataclass

from .evaluate import names, natural, require
from .task_prefix_assignment import PrefixObserver
from .task_shared_assignment import Use, _check_job

PROFILE = 'Lab02-recipients-shadow/1'


@dataclass(frozen=True)
class Product:
    use: Use
    version: str  # Immutable output identity within this exact execution.
    received: int


@dataclass(frozen=True)
class Block:
    required: bool
    writes: tuple  # (job token in this batch, output version, destination)


@dataclass(frozen=True)
class Queue:
    product: Product
    directory_revision: str
    blocks: tuple
    complete: bool
    received: int


@dataclass(frozen=True)
class Directory:
    revision: str
    received: int
    # Positive one-role attestations, scoped to this batch, per destination.
    batch: str
    roles: tuple
    frozen: bool  # Immutable through resolution of all blocks, including retries.


@dataclass(frozen=True)
class Bounds:
    certain: frozenset
    possible: frozenset
    empty_possible: bool


@dataclass(frozen=True)
class Horizon:
    destinations: Bounds
    roles: Bounds


def _bounds(blocks):
    """Nonempty projections of atomic writes in order, after version filtering."""
    first = None
    potential, forced, prefix = set(), set(), set()
    for required, values in blocks:
        potential.update(values)
        if not forced:
            prefix.update(values)
            first = values.copy() if first is None else first.intersection(values)
        if required:
            forced.update(values)
    empty = not forced
    return (Bounds(frozenset() if empty else frozenset(first), frozenset(prefix), empty),
            Bounds(frozenset(forced), frozenset(potential), empty))


def recipients(blocks, token, version, roles):
    """First committed block USING version and all committed uses of version."""
    require(type(blocks) is tuple and len(blocks) <= 256 and names([token]) and names([version]),
            'invalid queue')
    targets = []
    for block in blocks:
        require(type(block) is Block and type(block.required) is bool
                and type(block.writes) is tuple and 0 < len(block.writes) <= 256,
                'invalid block')
        selected = set()
        for item in block.writes:
            require(type(item) is tuple and len(item) == 3 and
                    all(names([s]) for s in item), 'invalid write')
            operation, v, dest = item
            if operation == token and v == version:
                require(roles.get(dest) in ('ticket', 'case'), 'missing role')
                selected.add(dest)
        if selected:
            targets.append((block.required, selected))
    # A role can be certain even when no individual recipient is certain.
    projected = [(r, {roles[x] for x in group}) for r, group in targets]
    return tuple(Horizon(d, p) for d, p in zip(_bounds(targets), _bounds(projected), strict=True))


def _verified(directory, book, uses, products, queues, tick):
    require(type(directory) is Directory and names([directory.revision])
            and directory.frozen is True and directory.batch == book.batch and natural(directory.received)
            and book.received <= directory.received < tick and type(directory.roles) is tuple,
            'invalid directory')
    roles = {}
    for pair in directory.roles:
        require(type(pair) is tuple and len(pair) == 2 and names([pair[0]])
                and pair[0] not in roles and pair[1] in ('ticket', 'case'), 'conflicting roles')
        roles[pair[0]] = pair[1]
    observed = {}
    for product in products:
        require(type(product) is Product and type(product.use) is Use and
                natural(product.use.received) and natural(product.use.used)
                and natural(product.received) and product.use.received <= product.received < tick
                and names([product.version]), 'invalid result')
        _check_job(product.use.job, book.resource)
        key = product.use.job.key
        require(key not in observed and uses.get(key) == product.use, 'wrong execution')
        observed[key] = product
    result = {}
    for queue in queues:
        require(type(queue) is Queue and queue.complete is True
                and directory.revision == queue.directory_revision and natural(queue.received)
                and directory.received <= queue.received < tick
                and type(queue.product) is Product and type(queue.product.use) is Use
                and natural(queue.product.use.received) and natural(queue.product.use.used)
                and natural(queue.product.received) and queue.product.received <= queue.received,
                'unconfirmed queue')
        _check_job(queue.product.use.job, book.resource)
        key = queue.product.use.job.key
        require(key not in result and observed.get(key) == queue.product, 'wrong result')
        result[key] = recipients(queue.blocks, queue.product.use.job.token,
                                 queue.product.version, roles)
    return result


def estimate(book, cutoff, sources, journal, ttl, tick, parsed, uses,
             products, queues, directory):
    """One cut per batch. A pair of conditional phase sets for each registered job.

    Neither the original assignment nor a recipient label alone is a phase.
    Only a confirmed mechanism combined with a unique, unavoidable attested
    role can narrow a pair. This experimental output expires at this cut.
    """
    observer = PrefixObserver(book, (), cutoff, sources, journal, ttl, policy='direct')
    # No slot-owner records: the prefix layer only validates observations.
    snapshot = observer.advance(tick, parsed, uses)
    reason, bounds = snapshot.stopped, {}
    if reason is None:
        try:
            bounds = _verified(directory, book, observer.uses, products, queues, tick)
        except (TypeError, ValueError, KeyError) as exc:
            reason = str(exc) if isinstance(exc, ValueError) else 'invalid evidence'
    answers = []
    for job, row in zip(book.jobs, snapshot.answers, strict=True):
        base = tuple(row['phases'])
        valid = (reason is None and job.key in observer.core._eligible and
                 job.key in observer.uses and len(base) == 2 and base[0] == 'q0')
        pair = bounds.get(job.key) if valid else None
        answer = dict(profile=PROFILE, key=job.key, tick_ns=tick, base=base, error=reason,
                      automatic_defender_action_authorized=False, horizons=pair)
        for i, label in enumerate(('first', 'all')):
            answer[label] = base
            if pair is not None:
                roles = pair[i].roles
                if len(roles.certain) == 1 and roles.certain == roles.possible:
                    answer[label] = (base[int('case' in roles.certain)],)
        answers.append(answer)
    return tuple(answers)
