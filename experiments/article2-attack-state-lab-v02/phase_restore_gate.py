"""Only admit a supported proposal whose own calibration set passed validation."""
from dataclasses import dataclass


@dataclass(frozen=True)
class RestoreGate:
    eligible: frozenset

    def __post_init__(self):
        if type(self.eligible) is not frozenset or not all(type(q) is int and q in range(6)
                                                          for q in self.eligible):
            raise ValueError('invalid phase roster')

    def apply(self, strict, support):
        if any(type(q) is not int or q not in range(7) for q in (strict,support)):
            raise ValueError('invalid phase code')
        if strict!=6:
            if strict!=support:
                raise ValueError('proposal changed a singleton')
            return strict
        return support if support in self.eligible else 6
