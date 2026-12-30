"""An optional positive prerequisite for narrowing a matched task to routine.

Reviewers are authenticated by the upstream recorder. Here an identity means
a stable account id, not a display name. The archive adapter only tests a
necessary condition, never a statement about intent or a complete snapshot.
"""
from dataclasses import dataclass

from .evaluate import names, natural


@dataclass(frozen=True)
class Review:
    reviewer: str
    revision: str
    state: str
    submitted: int
    eligible: bool  # independent role directory as of the action


def attested(revision, author, executor, start, reviews):
    """Pure event-time check. Caller supplies a pre-action prefix of one object.

    A time tie with the action is unresolved. A blocking decision on the
    selected version survives until a later approval by that same reviewer.
    A dismissal in an archive can have happened later than the recorded
    submission. Its original status cannot be reconstructed here.
    """
    if not natural(start) or not all(names([s]) for s in (revision, author, executor)):
        return False
    latest = {}
    for entry in reviews:
        if (type(entry) is not Review or not names([entry.reviewer])
                or type(entry.eligible) is not bool or not natural(entry.submitted)):
            return False
        if entry.submitted > start or not entry.eligible or entry.state == 'COMMENTED':
            continue
        if not names([entry.revision]):
            return False
        if entry.revision != revision:
            continue
        if (entry.state not in ('APPROVED', 'CHANGES_REQUESTED')
                or entry.submitted == start):
            return False
        actor = entry.reviewer
        prev = latest.get(actor)
        if prev is None or entry.submitted > prev[0]:
            latest[actor] = (entry.submitted, {entry.state})
        elif entry.submitted == prev[0]:
            prev[1].add(entry.state)
    return (any(person not in (author, executor) for person in latest)
            and all(states == {'APPROVED'} for _, states in latest.values()))
