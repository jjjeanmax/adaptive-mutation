"""Shared passive feature extraction with three controls and three paired checks."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import live111 as base
from live107 import parse, pack, require
from phase_pulse import ReadHistory, ReadDecision, PulseReceiver, MODES, token

RULES = ('agree', 'confirm', 'watch5', *MODES)


def receiver(mode):
    require(mode in RULES)
    return PulseReceiver(mode) if mode in MODES else base.receiver(mode)


class Combined(base.Combined):
    def __init__(self):
        super().__init__()
        self.filters = {'watch5': self.filters['watch5']}
        self.recent = ReadHistory()
        self.decisions = {m: ReadDecision(m) for m in MODES}

    def update(self, row):
        msg = super().update(row)
        ids = msg['session'], msg['task']
        x, y, _, p5 = msg['scores']
        del msg['responses']['repeated']
        flags = dict(final=msg['final'], available=all(row['sources'].values()))
        batch = [(round(e['occurred_s']*1e9), token(e)) for e in row['events']]
        age = self.recent.update(ids, msg['tick'], batch, **flags)
        for mode, obj in self.decisions.items():
            reply = obj.apply(ids, msg['tick'], x, y, p5, msg['responses']['confirm'], age, **flags)
            msg['responses'][mode] = reply
        return msg


if __name__ == '__main__':
    with base.base.live106.live103.models.threadpool_limits(limits=1):
        engine = Combined()
        out = sys.stdout.buffer
        out.write(pack('ready'))
        out.flush()
        for line in sys.stdin.buffer:
            require(line.endswith(b'\n'))
            out.write(pack(engine.update(parse(line))))
            out.flush()
        require(all(v == -1 for v in engine.last.values()))
        require(not engine.recent.entries and not any(obj.entries for obj in engine.decisions.values()))
        require(not engine.filter.past and not engine.support.entries)
        require(not any(obj.entries for obj in (*engine.checks.values(),
                                                *engine.recheck.values(), *engine.filters.values())))
