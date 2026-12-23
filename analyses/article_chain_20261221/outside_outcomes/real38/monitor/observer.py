"""One request per stream. No fields for cohort, merge, or outcome."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Review:
    time: int
    state: str
    revision: str
    kind: str | None = None
    own: bool | None = None
    target_time: int | None = None


@dataclass(frozen=True)
class Estimate:
    revision: str | None
    reason: str
    kind: str | None = None
    own: bool | None = None
    age: int | None = None


def visible(stream, cut, delay=0, drop=None):
    if delay < 0 or drop not in (None, 'withdrawal', 'latest'):
        raise ValueError('unsupported channel')
    prefix = [r for r in stream if r.time + delay < cut]
    if drop == 'withdrawal':
        return [r for r in prefix if r.state != 'withdrawal']
    if drop == 'latest':
        latest = max((r.time for r in prefix if r.state == 'approval'),default=None)
        return [r for r in prefix if r.time != latest or r.state != 'approval']
    return prefix


def predict(prefix, cut, *, check_conflicts):
    if any(r.time >= cut or not r.revision or
           r.state not in ('approval','withdrawal','change','comment') for r in prefix):
        raise ValueError('invalid prefix')
    latest = max((r.time for r in prefix if r.state == 'approval'), default=None)
    if latest is None:
        return Estimate(None,'no_approval')
    options = {r for r in prefix if r.time == latest and r.state == 'approval'}
    if len(options) != 1:
        return Estimate(None,'tie')
    choice, = options
    if check_conflicts:
        recent = [r for r in prefix if r.time >= latest]
        if any(r.state == 'withdrawal' and r.revision == choice.revision
               and r.target_time in (None,latest) for r in recent):
            return Estimate(None,'withdrawn')
        if any(r.state == 'change' for r in recent):
            return Estimate(None,'change')
        if any(r.state != 'withdrawal' and r.revision != choice.revision for r in recent):
            return Estimate(None,'other_revision')
    return Estimate(choice.revision,'selected',choice.kind,choice.own,cut-latest)
