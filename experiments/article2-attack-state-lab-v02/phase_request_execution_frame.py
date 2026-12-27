"""An executor-local proof of which allocation an in-flight call actually uses.

Use under the worker's own serialization, including the final mutation. Never
deserialize a Frame from a request. Tokens and generations are routing fields,
not substitutes for a reference from the running invocation.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True, eq=False)
class Frame:
    slot: str
    generation: int
    opened: int
    operand: object = field(repr=False)


class ExecutionFrames:
    """One local session. An active generation can be opened exactly once."""

    def __init__(self):
        self._active = {}
        self._highest = {}
        self._last = -1

    def _time(self, at):
        if type(at) is not int or at < 0 or at < self._last or at >= 1 << 63:
            raise ValueError('invalid executor time')
        self._last = at

    def open(self, slot, generation, operand, at):
        self._time(at)
        if (type(slot) is not str or not slot or type(generation) is not int
                or generation <= self._highest.get(slot, 0) or operand is None):
            raise ValueError('invalid or reused allocation')
        entry = Frame(slot, generation, at, operand)
        self._active[slot] = entry
        self._highest[slot] = generation
        return entry

    def current(self, frame):
        return (type(frame) is Frame and type(frame.slot) is str
                and self._active.get(frame.slot) is frame)

    def retire(self, frame, at):
        self._time(at)
        if not self.current(frame):
            return False
        del self._active[frame.slot]
        return True

    def forget(self, slot, at):
        self._time(at)
        return self._active.pop(slot, None)

    def check(self, frame, operand, at, margin):
        self._time(at)
        return (type(margin) is int and margin >= 0 and self.current(frame)
                and frame.operand is operand and frame.opened + margin < at)
