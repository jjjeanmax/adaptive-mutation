"""Only accelerate the start of a possible collection episode, without a phase label."""
from phase_monitor import require
from phase_pulse import PulseMonitor, PulseReceiver, ReadDecision

MODES = ('front','entry')


class EntryDecision:
    """A positive channel indication keeps the normal delay for the next ten requests."""
    def __init__(self, mode):
        require(mode in MODES)
        self.mode = mode
        self.base = ReadDecision('prompt' if mode=='front' else 'pulse')
        self.last = {}

    def apply(self, ids, tick, current, onset, p5, responses, age, *, final, available):
        previous = self.last.get(ids)
        if previous is not None and tick-previous<=10:
            age = None
        result = self.base.apply(ids,tick,current,onset,p5,responses,age,
                                 final=final,available=available)
        if final or not available:
            self.last.pop(ids,None)
        elif 5 in (current,onset):
            self.last[ids] = tick
        elif previous is not None and tick-previous>=10:
            self.last.pop(ids,None)
        return result


class EntryMonitor(PulseMonitor):
    def __init__(self, mode='entry'):
        super().__init__('pulse')
        self.decision = EntryDecision(mode)


class EntryReceiver(PulseReceiver):
    def __init__(self, mode='entry'):
        require(mode in MODES)
        super().__init__('pulse')
        self.mode = mode
