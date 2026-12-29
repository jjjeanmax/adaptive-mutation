"""One observable approval decision. Never emit an attack phase."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Request:
    actor: str
    session: str
    object_id: str
    clock: float
    stamp: int

    @property
    def day(self):
        return self.stamp // 86_400_000_000


@dataclass(frozen=True)
class Review:
    request: Request
    next_clock: float | None
    next_stamp: int | None
    revision: tuple
    members: frozenset
    approved: bool
    ordinal: int

    def available(self, at: Request) -> bool:
        r = self.request
        return (r.day == at.day and self.next_clock is not None
                and self.next_stamp is not None
                and r.clock < self.next_clock < at.clock
                and r.stamp < self.next_stamp < at.stamp
                and r.actor in self.members and r.object_id == self.revision[0])


def prior_revision(at: Request, external, drop=None):
    known = [r for r in external
             if r.available(at) and r.request.object_id == at.object_id
             and (drop is None or r.ordinal % 2 != drop)]
    if len({r.revision for r in known}) != 1:
        return None
    for r in known:
        if (r.request.actor != at.actor and r.request.session != at.session
                and r.request.actor != r.revision[-1] and not r.approved
                and at.actor not in r.members):
            return r.revision
    return None


RULES = ('never', 'own', 'prior', 'either', 'drop_even', 'drop_odd', 'drop_all')


def forecast(at: Request, history, external):
    source = tuple(external)
    own = any(r.request.actor == at.actor and r.available(at) for r in history)
    signals = tuple(prior_revision(at, source, k) for k in (None, 0, 1))
    other, even, odd = (s is not None for s in signals)
    return tuple(map(int, (False, own, other, own or other, own or even, own or odd, own))), signals
