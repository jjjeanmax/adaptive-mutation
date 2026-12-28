"""One in-process consumer of bounded integer linear recipes.

The owner, dispatcher and installed program must be supplied by an
authenticated adapter. Slot changes and consumption are serialized by
the caller on one thread. Neither result authorizes execution or identifies
an incident. Never evaluate arbitrary code or read source values in offer().
"""
from phase_request_linear_use import (
    ALL, MAX_AGE, MAX_ID, WIDTH, Evidence, Manifest, Observation, Snapshot,
    UNKNOWN, _ints, inspect_use,
)

BASIS = tuple(tuple(int(i == j) for j in range(WIDTH)) for i in range(WIDTH))


def weights(steps):
    """Propagate exact coefficients, including dependencies that cancel."""
    if type(steps) is not tuple or not 1 <= len(steps) <= 32:
        return None
    rows = list(BASIS)
    for step in steps:
        if type(step) is not tuple or len(step) != 4 or any(type(v) is not int for v in step):
            return None
        i, a, j, b = step
        if not (0 <= i < len(rows) and 0 <= j < len(rows) and abs(a) <= 8 and abs(b) <= 8):
            return None
        rows.append(tuple(a*x+b*y for x,y in zip(rows[i],rows[j],strict=True)))
    return rows[-1]


def evaluate(steps, values):
    """Numeric path, only for installed and already validated local recipes."""
    row = list(values)
    for i, a, j, b in steps:
        row.append(a*row[i]+b*row[j])
    return row[-1]


def unknown(prior=ALL):
    return Evidence(UNKNOWN,UNKNOWN,
                    prior|1 if type(prior) is int and 1 <= prior <= ALL else ALL,0)


def inspect_recipe(frame, start, cut, prior):
    if (type(frame) is not Snapshot or type(frame.program) is not Manifest
            or type(frame.program.observation) is not Observation):
        return unknown(prior)
    observation = frame.program.observation
    coeff = weights(observation.data)
    if coeff is None:
        return unknown(prior)
    doc = frame.program._replace(observation=observation._replace(data=coeff))
    return inspect_use(frame._replace(program=doc),start,cut,prior)


class Receiver:
    """One outstanding reference, invalidated on any installation or take."""

    def __init__(self, frame):
        self.replace(frame)

    def replace(self, frame):
        self._frame = frame
        self._pending = None

    def offer(self, start, cut, prior):
        result = inspect_recipe(self._frame,start,cut,prior)
        ticket = object()
        self._pending = ticket,cut,prior,result
        return ticket

    def take(self, ticket, key, now):
        pending, self._pending = self._pending, None
        if pending is None or ticket is not pending[0]:
            return unknown()
        _,cut,prior,result = pending
        if (result.until == 0 or type(now) is not int or not cut < now < result.until
                or not _ints(key,7,1,MAX_ID) or self._frame.key != key):
            return unknown(prior)
        return result

    def compute(self, values):
        """Use exactly the installed instructions on the trusted numeric path."""
        return evaluate(self._frame.program.observation.data,values)
