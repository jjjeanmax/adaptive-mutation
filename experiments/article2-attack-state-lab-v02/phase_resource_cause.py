"""Neutral service adapter for the two verified capacity events in 282.

This adapter is inappropriate if a rejection can concern authority. A neutral
result only breaks the apparent refusal sequence in the feature history.
The original event and the actual queue disposition remain separate.
"""
from phase_request_dispatch_evidence import DispatchEvidence, disputed, match


class CapacityEvidence(DispatchEvidence):
    original = None
    limited = None

    def close(self, result, witness=None, *, size=None, access_source=False,
              admissions=(), closed=None):
        call = self._pending
        self.original = result,witness,access_source
        self.limited = None
        if (not self.broken and call is not None and type(closed) is int
                and self._end < self._at < closed
                and disputed(call,result,witness,access_source)):
            reason = match(admissions,call,self._at,closed)
            if reason in ('queued','full'):
                self.limited = reason
                result,witness,access_source = result._replace(status=409),None,False
        super().close(result,witness,size=size,access_source=access_source,
                      admissions=admissions,closed=closed)
