"""Shared passive feature extraction with three controls and three paired checks."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import live107 as base
from live107 import parse, pack, require
from phase_settle import CollectionEvidence, CollectionReceiver, MODES

RULES = ('agree', 'repeated', 'confirm', *MODES)


def receiver(mode):
    require(mode in RULES)
    return CollectionReceiver(mode) if mode in MODES else base.receiver(mode)


class Combined(base.Combined):
    def __init__(self):
        super().__init__()
        self.recheck = {'confirm': self.recheck['confirm']}
        self.filters = {m: CollectionEvidence(m) for m in MODES}

    def update(self, row):
        msg = super().update(row)
        ids = msg['session'], msg['task']
        x, y, _, p5 = msg['scores']
        for mode, obj in self.filters.items():
            reply = obj.apply(ids, msg['tick'], x, y, p5, msg['responses']['confirm'],
                              final=msg['final'], available=all(row['sources'].values()))
            msg['responses'][mode] = reply
        return msg


if __name__ == '__main__':
    with base.live106.live103.models.threadpool_limits(limits=1):
        engine = Combined()
        out = sys.stdout.buffer
        out.write(pack('ready'))
        out.flush()
        for line in sys.stdin.buffer:
            require(line.endswith(b'\n'))
            out.write(pack(engine.update(parse(line))))
            out.flush()
        require(all(v == -1 for v in engine.last.values()))
        require(not engine.filter.past and not engine.support.entries)
        require(not any(obj.entries for obj in (*engine.checks.values(),
                                                *engine.recheck.values(), *engine.filters.values())))
