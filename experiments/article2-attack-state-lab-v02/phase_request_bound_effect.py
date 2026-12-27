"""One-shot continuation for a specific registered operation at the receiver.

The caller supplies an independent expected work item, and the actual
work from the local executor, with identical monotonic clock semantics.
A caller combining different clocks or unable to bind both must leave
verified=False. The outcome is a passive estimate only.
"""
from phase_request_effect import Continuation as _Effect, Outcome, Witness
from phase_request_once import valid


class BoundContinuation:
    """Bind the witness during preview and spend it before a single update."""

    __slots__ = ('_effect','_expected','_seen','_preview','_closed')

    def __init__(self, source, expected, attempt, returned, amount, *, verified=False):
        self._closed = self._seen = False
        self._preview = None
        self._expected = expected
        valid_pair = (verified is True and valid(source) and valid(expected)
                      and source[:3]==expected[:3] and source.request!=expected.request)
        self._effect = _Effect(source,attempt,returned,amount,verified=valid_pair)

    def preview(self, proof, at, *, trusted=False):
        if self._closed or self._seen:
            self._closed = True
            return Outcome()
        self._seen = True
        out = self._effect.preview(proof,at,trusted=trusted)
        if out.committed_first:
            self._preview = (proof,at)
        return out

    def consume(self, proof, issued, opened, at, actual, current, mask, *,
                locked=False, trusted=False):
        if self._closed:
            return Outcome()
        self._closed = True
        if not self._preview:
            return Outcome()
        saved,cut = self._preview
        if (type(issued) is not int or type(opened) is not int or type(at) is not int
                or not cut<=issued<opened<=at
                or not valid(actual) or actual!=self._expected or type(proof) is not Witness):
            return Outcome()
        # Validate all types before equality (bool compares equal to int).
        out = self._effect.consume(proof,at,actual,current,mask,locked=locked,trusted=trusted)
        return out if out.committed_first and saved==proof else Outcome()
