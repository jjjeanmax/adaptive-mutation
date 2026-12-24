"""Observation-only process, one joint prediction packet per tick."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live103
from live104 import receiver as previous_receiver, pack, parse, require
from phase_history import Evidence
from phase_access import Support, AccessReceiver
from phase_corroboration import Corroboration, MODES, CorroboratedReceiver
from choose106 import RULES


def receiver(mode):
    if mode in MODES:
        return CorroboratedReceiver(mode)
    return AccessReceiver(mode) if mode=='access' else previous_receiver(mode)


class Combined(live103.Combined):
    def __init__(self):
        super().__init__()
        self.policies = {k:self.policies[k] for k in ('agree','both')}
        self.filter = Evidence('sustained')
        self.support = Support('access')
        self.checks = {m:Corroboration(m) for m in MODES}

    def update(self, row):
        msg = super().update(row)
        ids = msg['session'], msg['task']
        x,y,_,p = msg['scores']
        flags = dict(final=msg['final'], available=all(row['sources'].values()))
        replies = msg['responses']
        filtered = self.filter.apply(ids,msg['tick'],x,y,p,replies.pop('both'),**flags)
        replies['access'] = self.support.apply(ids,msg['tick'],x,y,p,filtered,**flags)
        for mode, check in self.checks.items():
            replies[mode] = check.apply(ids,msg['tick'],x,y,p,replies['access'],**flags)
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
        require(not engine.filter.past and not engine.support.entries and all(not check.entries for check in engine.checks.values()))
