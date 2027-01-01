"""Projection of retry effects in a two-bin, per-order idempotent consumer.

No phase is implied by a matching effect. The intended use is to keep
routine work possible when the operation-only answer would discard it.
"""
from dataclasses import dataclass

MATCH, DIFFERENT, UNKNOWN = 1, 2, 3


@dataclass(frozen=True)
class Scope:
    job: int
    worker: int
    resource: int
    attempt: int
    generation: int


@dataclass(frozen=True)
class Witness:
    scope: Scope
    # The issuer requests exactly one delivery to this bin for the job.
    requested: int
    # Ordered writes (deduplication key, bin) accepted for execution.
    actions: tuple[tuple[int, int], ...]
    # None = unavailable. () = receiver certifies it has no prior entry.
    # Protocol allows at most one earlier posting, under the initial key.
    prior: tuple[tuple[int, int], ...] | None
    initial_key: int


def _nat(v):
    return type(v) is int and v >= 0


def _pairs(values):
    return (type(values) is tuple and
            all(type(item) is tuple and len(item) == 2 and _nat(item[0])
                and _nat(item[1]) and item[1] < 2 for item in values))


def project(current, witness):
    """Return possible outcomes over all allowed receiver pre-states.

    Assumes a complete queue snapshot and an immutable resource, a fixed
    issuer request, unique first-write-wins keys per job and no later
    commands. An absent acknowledgement need not imply non-delivery.
    """
    if (not isinstance(current, Scope) or not all(_nat(v) for v in vars(current).values())
            or not isinstance(witness, Witness) or witness.scope != current
            or not all(_nat(v) for v in vars(witness.scope).values())
            or not _nat(witness.requested) or witness.requested > 1
            or not _nat(witness.initial_key) or not _pairs(witness.actions)):
        return UNKNOWN
    prior, key = witness.prior, witness.initial_key
    if prior is None:
        states = ((), ((key, 0),), ((key, 1),))
    elif not _pairs(prior) or len(prior) > 1 or (prior and prior[0][0] != key):
        return UNKNOWN
    else:
        states = (prior,)
    answer = 0
    for state in states:
        final = dict(state)
        for k, target in witness.actions:
            final.setdefault(k, target)
        answer |= MATCH if tuple(final.values()) == (witness.requested,) else DIFFERENT
    return answer


def protect_routine(mask, outcome):
    """Add q0 when consistent or undecided. Never remove an existing phase."""
    if type(mask) is not int or not 1 <= mask <= 63:
        raise ValueError("nonempty six-bit phase mask required")
    if type(outcome) is not int or outcome not in (MATCH, DIFFERENT, UNKNOWN):
        raise ValueError("invalid effect mask")
    return mask | (outcome & MATCH)


def stopped(scope, notice, outstanding):
    """True means quiescent for this job only. No phase label follows."""
    if not isinstance(scope, Scope) or not all(_nat(v) for v in vars(scope).values()):
        return None
    if not _pairs_of_status(notice, scope) or not _pairs_of_status(outstanding, scope):
        return None
    return notice[1] == 1 and outstanding[1] == 0


def _pairs_of_status(record, scope):
    return (type(record) is tuple and len(record) == 2 and isinstance(record[0], Scope)
            and all(_nat(v) for v in vars(record[0]).values()) and record[0] == scope
            and type(record[1]) is int and record[1] in (0, 1))
