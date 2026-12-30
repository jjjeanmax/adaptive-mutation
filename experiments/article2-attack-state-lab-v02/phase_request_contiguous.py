"""Only narrow an unresolved estimate, using the intact trailing history.

The ordinary issue() interface returns just the guarded answer. compare()
provides the accounting baseline, 363C and this variant for paired tests.
"""
from phase_request_erased import ANY, Stream, _gap, _trim, m
from phase_request_resolution import Resolution, _pair, _supported, _trace


def _safe(guard, group, precise, coarse, split, pair):
    base, proposal = pair
    if base == proposal or proposal & ~base or base.bit_count() == 1:
        return base
    exact = _trace(guard, group, precise)
    answer = exact.answer
    if exact.node is None or answer.bit_count() == 1:
        return answer
    # The needed suffix must be strictly deeper than the supported
    # fine history. Do not look across even one missing request.
    expanded = guard.roots[group]
    for symbol in coarse:
        if symbol == ANY:
            break
        expanded = guard._step(expanded, symbol)
        if expanded is None:
            break
        if expanded.depth > exact.depth and expanded.pure:
            if (expanded.answer & answer) and _supported(guard, expanded, split):
                return proposal if proposal == (expanded.answer | exact.added) else base
            break
    return answer


class Contiguous(Resolution):
    def stream(self):
        return ContiguousStream(self)


class ContiguousStream(Stream):
    def __init__(self, model):
        super().__init__(model._boundary)
        self._split = model._split
        self._coarse = (m.START,)
        self._last = None

    def _issue(self, number, method, op, compare):
        if self._pending is not None:
            raise ValueError("previous request still pending")
        if type(number) is not int or number < self._next:
            raise ValueError("invalid or repeated sequence number")
        gap = _gap(number - self._next, None)
        group = m.choices(method, op)
        coarse = tuple(_trim(gap + self._coarse))
        precise = tuple(_trim(gap + self._history))
        args = (self._guard, group, precise, coarse, self._split)
        pair = _pair(*args)
        answer = _safe(*args, pair)
        result = (*pair, answer) if compare else answer
        self._pending, self._next = group, number+1
        self._history, self._coarse = precise, coarse
        self._last = m.symbols(m.choices(method, None), None)
        return result

    def issue(self, number, method, op):
        return self._issue(number, method, op, False)

    def compare(self, number, method, op):
        return self._issue(number, method, op, True)

    def finish(self, status, *, confirmed=None):
        super().finish(status, confirmed=confirmed)
        self._coarse = tuple(_trim((self._last,) + self._coarse))
        self._last = None
