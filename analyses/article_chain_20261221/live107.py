"""Passive two-channel monitor with separately attributable rechecks."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live106
from live106 import live103, parse, pack, require
from choose107 import RULES
from phase_recheck import MODES, Recheck, RecheckReceiver


def receiver(mode):
    return RecheckReceiver(mode) if mode in MODES else live106.receiver(mode)


class Combined(live106.Combined):
    def __init__(self):
        super().__init__()
        self.checks = {'repeated':self.checks['repeated']}
        self.recheck = {m:Recheck(m) for m in MODES}

    def update(self,row):
        msg = super().update(row)
        ids = msg['session'],msg['task']
        x,y,_,p = msg['scores']
        flags = dict(final=msg['final'],available=all(row['sources'].values()))
        replies = msg['responses']
        del replies['access']
        for m,obj in self.recheck.items():
            replies[m] = obj.apply(ids,msg['tick'],x,y,p,replies['repeated'],**flags)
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
        require(all(v==-1 for v in engine.last.values()))
        require(not engine.filter.past and not engine.support.entries)
        require(not any(c.entries for c in (*engine.checks.values(),*engine.recheck.values())))
