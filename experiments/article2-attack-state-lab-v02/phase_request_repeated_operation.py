"""Permit a new observation cycle only on an explicit same-line opening.

The parent retains all operational history. Only the short feature view
may restart. Eligibility under this laboratory contract is not a phase label.
"""
from phase_request_operation_history import OperationHistory, Cycle, FIRST
from phase_request_handler_history import OPEN
from phase_request_two_lines import GAP


class RepeatedOperation(OperationHistory):
    def _predict(self, q, at, change, proof):
        # _open has reconciled the preceding group and prior client reports.
        vote = super()._predict(q, at, change, proof)
        if q.method != 'POST' or q.kind != OPEN:
            return vote
        entry = self.tracker.live.get(q.before)
        if entry is None or not entry[3]:
            return vote
        lane = entry[0]
        c = self._cycles[lane]
        if (c is None or c.opened < 0 or c.last <= c.opened
                or c.key != q.before or c.service != q.service
                or not 0 < at-c.last <= GAP
                or any(row[0] == lane for _, _, row in self._closed)
                or change is not None and change.service == c.service
                and change.ended >= c.started):
            return vote
        if any(s.issued >= c.started and s.reports & (2 if s.issued >= c.opened else 1)
               for s in self._slots[lane]):
            return vote
        # The candidate is invalidated on a notice or any conflicting
        # observation. It cannot support even one read until _commit has
        # checked the original completion, rotation and its opening witness.
        self._cycles[lane] = Cycle(q.before, q.service, at, at, FIRST)
        return vote
