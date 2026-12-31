"""Session hypotheses only. Neither an incident label nor an access decision."""
from typing import NamedTuple
from phase_session_history375 import SessionHistory, compatible


class Checks(NamedTuple):
    fallback: str | None
    veto: str | None
    fit: str | None
    strict: str | None
    candidates: int


class CheckedHistory(SessionHistory):
    """Keep ambiguous generations in contention, and never order ties by key."""
    def check_current(self, stamp, actor, device, warning, repeated):
        original = self.predict(stamp, actor, device, warning)
        base = original.latest_open if original.candidates else repeated
        if warning or not original.candidates:
            return Checks(base, base, base, None if warning else base, original.candidates)

        active = self._open[actor]
        fits = {key: when for key, (when, context) in active.items()
                if context is None or compatible(context, device)}
        veto = base if base in fits else None
        last = max(fits.values(), default=None)
        tied = [key for key, when in fits.items() if when == last]
        fit = tied[0] if len(tied) == 1 and active[tied[0]][1] is not None else None
        return Checks(base, veto, fit, fit, original.candidates)
