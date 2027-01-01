"""Local public-view access. No intent or outcome is transmitted to the observer."""
from phase_reference460 import References, UNLINKED, UNKNOWN, ALL


class Contexts:
    """Track actual use of a wider work area in separately issued contexts."""
    def __init__(self):
        self.book = References()
        self._active = {}
        self._last = None

    def open(self, ref, owner, slot):
        self.book.issue(ref, owner, slot)
        self._active[ref] = None

    def share(self, ref, owner, other):
        self.book.transfer(ref, owner, other)

    def visit(self, ref, wide):
        self.book.resolve(ref)
        if type(wide) is not bool:
            raise ValueError('invalid access state')
        self._active[ref] = wide
        self._last = ref

    def snapshot(self, ref, task):
        link = self.book.relationship(ref, task)
        if link == UNKNOWN or self._last is None or self._active[ref] is None:
            return UNKNOWN, None, None
        return link, self._active[self._last], self._active[ref]


def estimate(context, prior):
    link, last, actual = context
    if link == UNKNOWN:
        return (ALL,)*4, False
    if type(actual) is not bool or type(last) is not bool:
        raise ValueError('invalid snapshot')
    # The caller is the first C on a new line. The train-only cold-start
    # prediction for that kind was prepared before starting the service.
    base = prior[link]
    selected = 8 if actual else 2
    exact = selected if link == UNLINKED else 1
    recent = (8 if last else 2) if link == UNLINKED else 1
    return (base, recent, exact, selected | 1), link == UNLINKED and actual
