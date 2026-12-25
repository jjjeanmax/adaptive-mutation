"""Project every feasible one-use link onto a coarse, documented class.

The label is an attribute of a record, never a permission, task identity
or an incident phase. A missing class on any candidate stays unresolved.
No inference from the absence of an approval. Same contract as Obligations.
"""
from typing import NamedTuple
from phase_invocation import valid
from phase_obligation_link import Obligations


class Projection(NamedTuple):
    basis: str | None
    classes: tuple
    reason: str

    @property
    def unanimous(self):
        return self.classes[0] if len(self.classes) == 1 else None


class ProjectedObligations:
    """One trusted scope. Classes must be available with the corresponding basis.

    The caller must pass every closed timestamp group, including those
    with known gaps. An empty class tuple explicitly marks unknown content.
    """
    def __init__(self, scope):
        self._pool = Obligations(scope)
        self._labels = {}

    def before(self, scope, at):
        link = self._pool.before(scope, at)
        if link.basis is None and link.reason != 'multiple':
            return Projection(None, (), link.reason)
        classes = set()
        for key in self._pool.candidates:
            values = self._labels[key]
            if not values:
                return Projection(link.basis, (), 'unknown_class')
            classes.update(values)
        reason = 'unanimous' if len(classes) == 1 else 'ambiguous'
        return Projection(link.basis, tuple(sorted(classes)), reason)

    def settle(self, scope, at, grants=(), uses=(), *, complete):
        """Close a group. grants is a tuple of (basis ID, tuple of possible classes).

        A nonempty answer refers to each use in this group individually,
        without asserting that all combinations of their answers are feasible.
        """
        if not (type(grants) is tuple and all(
                type(g) is tuple and len(g) == 2 and valid(g[0]) and
                type(g[1]) is tuple and all(map(valid, g[1])) for g in grants)):
            stop = self._pool.invalidate('invalid_grants')
            self._labels.clear()
            return Projection(None, (), stop.reason)
        prior = self.before(scope, at)
        link = self._pool.settle(scope, at, tuple(g[0] for g in grants),
                                 uses, complete=complete)
        if self._pool.disabled:
            self._labels.clear()
            return Projection(None, (), link.reason)
        self._labels.update(grants)
        if not self._pool.count:
            self._labels.clear()
        if not uses:
            return Projection(None, (), 'no_use')
        return Projection(link.basis, prior.classes, prior.reason)
