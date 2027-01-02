"""Streaming adapter combining the legacy estimate with a proved singleton.

Never overwrite the state of either history. A decision can change only
if every surviving exact trace agrees, including after a dropped reply.
"""
from phase_probe479c import Probe


class Consensus:
    def __init__(self, base, probe, mode='ask'):
        if not isinstance(probe, Probe):
            raise TypeError('expected finite probe')
        self.base = base.start('defer')
        self.probe = probe.start(mode)
        self.last = None

    def question(self, op):
        return self.probe.question(op)

    def begin(self, op, reply=None):
        supported = self.probe.begin(op, reply)
        original = self.base.begin(op)
        self.last = (original, supported)
        return supported if supported.bit_count() == 1 else original

    def finish(self, code):
        self.probe.finish(code)
        self.base.finish(code)

    def unresolved(self):
        if self.last is None:
            raise ValueError('no estimate')
        original,supported = self.last
        return not (original & supported) and supported.bit_count()>1
