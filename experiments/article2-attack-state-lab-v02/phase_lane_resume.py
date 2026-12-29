"""Conditionally retain passive history across an explicitly signalled outage."""
from phase_lane_links import Lanes, KEEP, LIMIT


class ResumeLanes(Lanes):
    """Use one instance per session. A continuity guarantee covers both
    client aliases, the resource namespace, and the time base. It must
    hold on *every* missing tick to preserve pre-outage observations.
    Neither an old answer nor an old response can open the output gate.
    """
    def __init__(self):
        super().__init__()
        self.barrier = None

    def update(self, cut, http, clients, available=True, *, continuous=False):
        if type(continuous) is not bool:
            self.valid = False
            raise ValueError('bad continuity flag')
        if not available:
            past, lanes = self.http, self.lanes
            result = super().update(cut, http, clients, available)
            self.barrier = cut
            if continuous:
                self.http = [r for r in past if r[0] >= cut-KEEP-LIMIT]
                self.lanes = [[r for r in lane if r[0] >= cut-KEEP] for lane in lanes]
            return result
        if self.barrier is None:
            return super().update(cut, http, clients, available)
        # Validate before dropping any delayed tail. A response emitted
        # inside the gap may arrive on the first healthy tick.
        if self.cut == self.barrier:
            past = self.http, self.lanes, self.cut
            super().update(cut, http, clients, available)
            self.http, self.lanes, self.cut = past
            clients = [[r for r in batch if r[0] >= self.barrier] for batch in clients]
        rows = super().update(cut, http, clients, available)
        return [row if lane and lane[-1][0] >= self.barrier else None
                for row, lane in zip(rows, self.lanes, strict=True)]
