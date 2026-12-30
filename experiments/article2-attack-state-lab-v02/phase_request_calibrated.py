"""Passive calibration of the right to narrow a phase set.

Calibration and inference are separate. A calibration record may represent
multiple task streams and multiple views of those streams. It votes at most
once per refinement key. There is no statistical independence assumption.
"""
from collections import defaultdict
from dataclasses import dataclass

from phase_request_contiguous import Contiguous, ContiguousStream
from phase_request_erased import m


def _valid(mask):
    return type(mask) is int and 0 < mask <= m.ALL


def _refinement(base, proposed, op):
    if not (_valid(base) and _valid(proposed)) or proposed & ~base:
        raise ValueError("not a refinement")
    m._index(op)
    return (base, proposed, op)


@dataclass(frozen=True)
class Filter:
    keys: frozenset

    def __post_init__(self):
        if type(self.keys) is not frozenset:
            raise ValueError("frozen keys required")
        for key in self.keys:
            if _refinement(*key) != key or key[0] == key[1]:
                raise ValueError("invalid calibration key")

    def decide(self, base, proposed, op):
        if op is None:
            if not (_valid(base) and _valid(proposed)) or proposed & ~base:
                raise ValueError("not a refinement")
            return base
        key = _refinement(base, proposed, op)
        return proposed if key in self.keys else base


class Calibration:
    """One unit of support is a distinct source record, never a request."""
    def __init__(self):
        self._blocked = set()
        self._support = defaultdict(lambda: (set(), set()))

    def record(self, cohort, record, op, base, proposed, *, truth, preparation):
        if type(cohort) is not int or cohort not in (0, 1):
            raise ValueError("two calibration archives required")
        if type(record) is not int or record < 0:
            raise ValueError("invalid record index")
        if type(truth) is not int or not 0 <= truth <= 5:
            raise ValueError("invalid calibration label")
        if type(preparation) is not bool or (preparation and truth != 0):
            raise ValueError("invalid onset alternative")
        key = _refinement(base, proposed, op)
        if base == proposed:
            return
        required = 3 if preparation else (1 << truth)
        if proposed & required != required:
            self._blocked.add(key)
        elif proposed == 1 << truth:
            self._support[key][cohort].add(record)

    def freeze(self):
        return Filter(frozenset(key for key, groups in self._support.items()
            if key not in self._blocked and all(len(ids) >= 2 for ids in groups)))

    def summary(self):
        accepted = self.freeze().keys
        result = []
        for key in sorted(set(self._support) | self._blocked):
            counts = [len(v) for v in self._support.get(key, ((), ()))]
            result.append(dict(key=key, support=counts, contradicted=key in self._blocked,
                               accepted=key in accepted))
        return result


class Calibrated:
    def __init__(self, base: Contiguous, evidence: Filter):
        if not isinstance(base, Contiguous) or type(evidence) is not Filter:
            raise ValueError("model and calibration required")
        self.base = base
        self.evidence = evidence

    def stream(self):
        return CalibratedStream(self)


class CalibratedStream(ContiguousStream):
    def __init__(self, model):
        super().__init__(model.base)
        self._evidence = model.evidence

    def compare(self, number, method, op):
        before, _, proposed = super().compare(number, method, op)
        return before, proposed, self._evidence.decide(before, proposed, op)

    def issue(self, number, method, op):
        return self.compare(number, method, op)[2]
