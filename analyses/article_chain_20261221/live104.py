"""One causal worker for all six methods, no reference intervals or scenario labels."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import live103
from live103 import pack, parse, require
from phase_history import Evidence, HISTORY, HistoryReceiver
from phase_monitor import Receiver

RULES = ('agree', 'three', 'both', *HISTORY)


def receiver(mode):
    return HistoryReceiver(mode) if mode in HISTORY else Receiver(mode)


class Combined(live103.Combined):
    def __init__(self):
        super().__init__()
        self.policies = {k: self.policies[k] for k in RULES[:3]}
        self.checks = {k: Evidence(k) for k in HISTORY}

    def update(self, row):
        msg = super().update(row)
        ids = msg['session'], msg['task']
        x, y, _, support = msg['scores']
        for mode, check in self.checks.items():
            msg['responses'][mode] = check.apply(
                ids, msg['tick'], x, y, support, msg['responses']['both'],
                available=all(row['sources'].values()), final=msg['final'])
        return msg


if __name__ == '__main__':
    with live103.models.threadpool_limits(limits=1):
        engine = Combined()
        out = sys.stdout.buffer
        out.write(pack('ready'))
        out.flush()
        for line in sys.stdin.buffer:
            require(line.endswith(b'\n'))
            out.write(pack(engine.update(parse(line))))
            out.flush()
        require(all(v == -1 for v in engine.last.values()))
        require(all(not check.past for check in engine.checks.values()))
