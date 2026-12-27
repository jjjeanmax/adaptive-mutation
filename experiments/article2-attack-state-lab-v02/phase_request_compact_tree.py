"""Optional CPython descent for the unmodified DispatchModel graph.

Build explicitly with build_phase_compact.py and add .venv/local230 to
sys.path before import. Pure Python remains usable without local binaries.
"""
from phase_request_dispatch_tree import DispatchModel, compile_tree
from phase_request_task_intake import UNKNOWN, METHOD, COUNT, DEPTH, operation
from phase_request_handler_history import WIDTH

try:
    from _phase_compact import walk as _native
except ImportError:
    _native = None

NATIVE = _native is not None and (DEPTH, COUNT, WIDTH) == (48, 7, 68)


def _valid(row):
    return (type(row) is tuple and len(row) == 3 and
            type(row[0]) is int and 0 <= row[0] <= 1 and
            type(row[1]) is int and 0 <= row[1] <= 2 and
            type(row[2]) is int and row[2] >= 0)


class CompactModel:
    """Same inference contract. Invalid observations always retain all phases."""
    def __init__(self, model):
        self.nodes, self.root = compile_tree(model)
        self.fallback = DispatchModel(model)
        self.native = NATIVE

    def infer(self, history, method, service, kind):
        if (type(history) is not tuple or len(history) > DEPTH
                or not operation(method, service, kind)):
            return UNKNOWN
        if self.native:
            result = _native(self.nodes, self.root, history, METHOD[method], service, kind)
            if result is not NotImplemented:
                return UNKNOWN if result is None else result
        # Python service keys can exceed the optional fast path's integer range.
        if not all(map(_valid, history)):
            return UNKNOWN
        return self.fallback.infer(history, method, service, kind)
