"""One-shot synchronous acceptance by the owner at a work checkpoint."""
from phase_request_history import ALL, query_ok
from phase_request_preview import Proposal, consume


class Checkpoint:
    """One local owner thread. A producer can only send a proposal."""
    def __init__(self, active, start):
        self._active = active if query_ok(active) else None
        self._start = start
        self._open = self._active is not None and type(start) is int and start>=0

    def close(self):
        self._open = False
        self._active = None

    def take(self, proposal, issued, now):
        q = self._active
        opened = self._open
        self.close()
        if not (opened and type(proposal) is Proposal and type(proposal.at) is int
                and proposal.at==self._start):
            return ALL
        return consume(proposal,q,issued,now,live=True)
