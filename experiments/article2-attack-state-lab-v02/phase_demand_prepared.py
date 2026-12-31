"""One immutable work item, two registered alternatives, no rights or incident labels."""
from dataclasses import dataclass
from phase_demand_use import BOTH, direct, valid


@dataclass(frozen=True, slots=True, eq=False)
class Plan:
    entries: tuple
    revision: int


class Prepared:
    """The owner binds these objects to one current, immutable map generation.

    The hot selection path uses reference identity, never an address, a
    process id, tuple equality or a client-supplied generation on its own.
    Only the same serialized owner may choose a plan and change its map.
    """
    __slots__ = ("_first", "_second", "_epoch", "_ab")
    def __init__(self, first, second, epoch, primary, alternate):
        self._first = self._second = self._epoch = None
        self._ab = (BOTH, BOTH)
        if (type(first) is not Plan or type(second) is not Plan or epoch is None
                or type(first.revision) is not int or first.revision < 0
                or type(second.revision) is not int or second.revision != first.revision + 1
                or not valid(primary, first.revision) or not valid(alternate, second.revision)
                or primary.replies != alternate.replies or primary.budget != alternate.budget):
            return
        for plan, view in ((first, primary), (second, alternate)):
            if type(plan.entries) is not tuple or len(plan.entries) != 3:
                return
            for entry, slot in zip(plan.entries, view.slots, strict=True):
                if (type(entry) is not tuple or len(entry) != 3
                        or entry != (slot.demand, slot.priority, slot.active)):
                    return
        if any(a.known != b.known for a,b in zip(primary.slots, alternate.slots, strict=True)):
            return
        self._ab = direct(primary, first.revision), direct(alternate, second.revision)
        self._first, self._second, self._epoch = first, second, epoch

    def select(self, plan, epoch):
        if epoch is not self._epoch or epoch is None:
            return BOTH
        if plan is self._first:
            return self._ab[0]
        if plan is self._second:
            return self._ab[1]
        return BOTH
