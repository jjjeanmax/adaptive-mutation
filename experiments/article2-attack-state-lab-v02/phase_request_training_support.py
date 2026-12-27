"""Diagnostic support guard for the frozen passive task model, before issue."""
from phase_request_handler_history import signature
from phase_request_two_lines import ALL, GAP


class TrainingSupport:
    """No class labels or client identifiers. Never narrow a prediction."""
    def __init__(self, examples):
        self.vectors = frozenset(examples)

    def answer(self, mask, past, last, at, method, service, kind):
        if (type(mask) is not int or not 1<=mask<=ALL or last<0
                or not 0<at-last<=GAP):
            return ALL
        if signature(past,method,service,kind) not in self.vectors:
            return ALL
        return mask
