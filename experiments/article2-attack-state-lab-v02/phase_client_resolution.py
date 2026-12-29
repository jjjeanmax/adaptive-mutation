"""Event-ordered history with a selectable local clock resolution for idle gaps."""
from phase_client_order import OrderedHistory, MS
from phase_lane_links import check


class GapHistory(OrderedHistory):
    """Only the immediately preceding idle gap changes units.
    Do not use absolute timestamps, current response or future completions.
    """
    def __init__(self, *, quantum_ns):
        super().__init__()
        check(type(quantum_ns) is int and quantum_ns in (1000, MS))
        self.quantum_ns = quantum_ns

    def _vector(self, at, method, methods):
        v = super()._vector(at, method, methods)
        if v is not None:
            finish = self.items[-1][3]
            if finish >= 0:
                v[5] = (at - finish) // self.quantum_ns
        return v
