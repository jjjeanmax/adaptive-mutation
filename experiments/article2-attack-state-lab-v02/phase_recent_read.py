"""Passive collection timing with task-local support; no loss indices or phase labels."""
from phase_monitor import require
from phase_pulse import PulseMonitor, PulseReceiver, ReadDecision

MODES = ('prior', 'explicit', 'continuity', 'bridge')


class RecentRead:
    """Process a validated observation cut, preserving the base response on weak evidence."""
    def __init__(self, mode):
        require(mode in MODES)
        self.mode = mode
        self.base = ReadDecision('prompt')
        self.past = {}

    def apply(self, ids, tick, current, onset, p5, responses, age, *, final, available):
        last, last5, last4, usable = self.past.get(ids, (tick-1, None, None, False))
        require(last+1 == tick)
        if last5 is not None and tick-last5 > 10:
            last5 = None
        if last4 is not None and tick-last4 > 10:
            last4 = None
        explicit = 5 in (current, onset)
        if self.mode == 'prior':
            allow = usable
        elif self.mode == 'explicit':
            allow = explicit
        elif self.mode == 'bridge':
            allow = usable and (explicit or last4 is not None)
        else:
            allow = usable and explicit
        if last5 is not None or not allow:
            age = None
        replies = self.base.apply(ids, tick, current, onset, p5, responses, age,
                                  final=final, available=available)
        if final or not available:
            self.past.pop(ids, None)
        else:
            if explicit:
                last5 = tick
            if p5 < 0 or min(current, onset) < 4:
                last4 = None
            elif current == onset == 4:
                last4 = tick
            self.past[ids] = tick, last5, last4, p5 >= 0
        return replies


class RecentMonitor(PulseMonitor):
    """Opt-in, using the existing nanosecond observation and response contract."""
    def __init__(self, mode='continuity'):
        super().__init__('prompt')
        self.decision = RecentRead(mode)


class RecentReceiver(PulseReceiver):
    def __init__(self, mode='continuity'):
        require(mode in MODES)
        super().__init__('prompt')
        self.mode = mode
