"""Run, observe and use one allocation under the worker's own serialization.

Registration is a trust boundary. This class does not infer a task from its
operand or validate an upstream allocation record. Use only a local instance,
never construct one from a received reference to an existing frame.
"""
from dataclasses import dataclass, field
from typing import NamedTuple


class Outcome(NamedTuple):
    checked: int
    allowed: bool
    at: int
    finished: int
    applied: bool


@dataclass(frozen=True, eq=False, slots=True, init=False)
class WorkerInstance:
    _session: object = field(repr=False)
    _operand: object = field(repr=False)
    _frame: object = field(repr=False)
    _tick: object = field(repr=False)

    def __init__(self, session, operand, tick, *, slot=None, generation=None):
        """Without a registration a new worker may compute but never apply."""
        if operand is None or not callable(tick) or (slot is None) != (generation is None):
            raise ValueError('incomplete worker registration')
        frame = None
        if slot is not None:
            frame = session.open_frame(slot=slot, generation=generation, operand=operand, at=tick())
            if frame.operand is not operand:
                raise ValueError('unrelated operand')
        object.__setattr__(self, '_session', session)
        object.__setattr__(self, '_operand', operand)
        object.__setattr__(self, '_frame', frame)
        object.__setattr__(self, '_tick', tick)

    def execute(self, token, issue, compute):
        """Sample this allocation, run the issue callback, then compute."""
        observed = self._tick()
        if self._frame is not None:
            self._session.observe(token=token, frame=self._frame,
                                  operand=self._operand, at=observed)
        issue(observed)
        return compute(self._operand)

    def current(self, compute):
        return compute(self._operand)

    def apply(self, token, read, deadline, effect):
        """Verify and act without giving the frame to the caller.

        The clock, model and effect use the same local serialization.
        The effect must not re-enter the observer or relinquish the slot.
        """
        checked = self._tick()
        allowed = self._frame is not None and self._session.usable(
            token=token, frame=self._frame, operand=self._operand, at=checked)
        at = self._tick()
        apply = bool(allowed and type(read) is int and type(deadline) is int
                     and 0 <= read < at < deadline)
        if apply:
            effect(self._operand)
        return Outcome(checked, allowed, at, self._tick(), apply)

    def retire(self):
        return self._frame is not None and self._session.retire(self._frame, at=self._tick())
