"""Replay both preselected policies on each prefix in a separate process."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live101
from live101 import models, pack, parse, require
from phase_early import Early

MODES = ('agree', 'both')


class Stream(live101.Stream):
    def __init__(self):
        super().__init__()
        self.policies = {m:Early(m) for m in MODES}


class Consumer(live101.Consumer):
    """Reuse the pinned two-channel validator, preserving both policy identities."""
    def accept(self,msg,parsed,clock):
        rows = msg['responses']
        require(type(rows) is dict and set(rows)==set(MODES))
        wire = dict(msg,responses={'agree':rows['agree'],'combo':rows['both']})
        end, usable = super().accept(wire,parsed,clock)
        return end, dict(agree=usable['agree'],both=usable['combo'])


def run():
    stream = Stream()
    out = sys.stdout.buffer
    out.write(pack('ready'))
    out.flush()
    for line in sys.stdin.buffer:
        try:
            require(line.endswith(b'\n'))
            msg = stream.update(parse(line))
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            msg = dict(status='invalid',possible=list(range(6)))
        out.write(pack(msg))
        out.flush()
    require(all(t == -1 for t in stream.last.values()))


if __name__ == '__main__':
    with models.threadpool_limits(limits=1):
        run()
