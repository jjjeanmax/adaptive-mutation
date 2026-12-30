"""Passive two-stage projection for one authenticated serial stream.

The caller validates the packet, stream binding and freshness before handing
over the decoded operation. The sequence is used only to join observations.
History is refined only by close(). A preview cannot change a past output.
"""
from phase_request_trie import Stream, m


class Observed(Stream):
    def __init__(self, model):
        super().__init__(model)
        self._number = 0
        self._seen = None
        self._method = None

    def _expect(self, seq):
        if type(seq) is not int or seq != self._number:
            raise ValueError('wrong serial request')

    def _kind(self, op):
        if self._pending is None or op is None:
            raise ValueError('missing operation or open request')
        confirmed = m.choices(self._method, op)
        if confirmed & ~self._pending or self._seen not in (None, confirmed):
            raise ValueError('conflicting operation')
        return confirmed

    def open(self, seq, method, visible):
        self._expect(seq)
        masks = super().issue(method, visible)
        self._method = method
        return masks

    def preview(self, seq, op):
        self._expect(seq)
        confirmed = self._kind(op)
        # Fork just the immutable past. Do not retain the narrow pending
        # mask, so preview-only and confirmed-history effects are separable.
        fork = self._model.stream()
        fork._history = self._history
        result = fork.issue(self._method, op)
        self._seen = confirmed
        return result

    def close(self, seq, status, *, confirmed=None):
        self._expect(seq)
        group = None if confirmed is None else self._kind(confirmed)
        super().finish(status, confirmed=group)
        self._number += 1
        self._method = self._seen = None

    def issue(self, *args, **kwargs):
        raise TypeError('use open with serial number')

    def finish(self, *args, **kwargs):
        raise TypeError('use close with serial number')
