"""Online version of the frozen 489A profile, joint and direct comparators.

Create one instance per trusted serial task. A gap uses issue(None) followed by
finish(None). Prediction precedes the reply and never takes a reference phase.
"""
from phase_request_exclusions import Stream as Legacy
from phase_request_graph402 import _check_op, _check_code
from phase_refine485c import METHODS
from phase_line489 import Evidence, refine


class Stream:
    def __init__(self, models):
        source, product, self.joint, tables = models
        self.base = Legacy(*source)
        self.product = product.start()
        self.evidence = Evidence(tables)
        self.rank = 0
        self.before = (None, None)
        self.pending = False

    def issue(self, op):
        if self.pending:
            raise RuntimeError("finish previous request first")
        if op is not None:
            _check_op(op)
        self.op = op
        self.pending = True
        i = self.rank
        self.rank += 1
        vote = self.evidence.observe(op)
        if op is None:
            return 0, 0, 0
        verb = 'GET' if op in 'GDCRX' else 'POST'
        raw = self.base.issue(i, verb, op)
        _, _, event, simple = self.product.request(op)
        joint = self.joint.choose(op, self.before, (raw, event, simple))[METHODS.index('joint')]
        profile = refine(joint, event, simple, op, vote, self.before)[2]
        return joint, profile, simple

    def finish(self, code):
        if not self.pending:
            raise RuntimeError("no open request")
        _check_code(code)
        if self.op is None and code is not None:
            raise ValueError("unexpected reply for an unobserved request")
        if self.op is not None:
            self.base.finish(code)
        self.product.completed(code)
        self.before = (self.op, code)
        self.pending = False
