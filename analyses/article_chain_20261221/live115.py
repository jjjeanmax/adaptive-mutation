"""One isolated scoring process. No roles, references or outcome files."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live107 as base
from live107 import pack, parse, require
from phase_returns import Returns, ReturnReceiver
from phase_linked_return import Linked, LinkedReceiver, MODES

EXTRA = ('zero','slow','loss')
RULES = ('agree','confirm', 'separate', *MODES, *EXTRA)


def receiver(mode):
    if mode in ('agree','confirm'):
        return base.receiver(mode)
    if mode=='separate':
        return ReturnReceiver()
    obj = LinkedReceiver('linked' if mode in EXTRA else mode)
    obj.mode = mode
    return obj


class Combined(base.Combined):
    def __init__(self):
        super().__init__()
        self.recheck = {'confirm': self.recheck['confirm']}
        self.control = Returns('separate')
        self.history = {m:Linked(m if m in MODES else 'linked') for m in RULES[3:]}

    def update(self, row):
        plain = dict(row)
        batches = plain.pop('returns')
        require(set(batches) == {'regular',*EXTRA})
        msg = super().update(plain)
        del msg['responses']['repeated']
        ids = msg['session'],msg['task']
        x,y = msg['scores'][:2]
        flags = dict(observed=msg['source']=='observed',available=all(row['sources'].values()),
                     final=msg['final'])
        msg['responses']['separate'] = self.control.apply(ids,msg['tick'],x,y,
                msg['responses']['confirm'],batches['regular'],**flags)
        events = [dict(e,occurred_ns=round(e['occurred_s']*1_000_000_000))
                  for e in plain['events'] if e['source']=='http']
        for m,obj in self.history.items():
            batch = batches[m if m in EXTRA else 'regular']
            msg['responses'][m] = obj.apply(ids,msg['tick'],x,y,msg['responses']['confirm'],events,
                                             batch,up=True,**flags)
        return msg


if __name__ == '__main__':
    with base.live103.models.threadpool_limits(limits=1):
        engine = Combined()
        out = sys.stdout.buffer
        out.write(pack('ready'))
        out.flush()
        for line in sys.stdin.buffer:
            require(line.endswith(b'\n'))
            out.write(pack(engine.update(parse(line))))
            out.flush()
        require(all(v == -1 for v in engine.last.values()))
        require(not engine.control.entries)
        require(not engine.filter.past and not engine.support.entries)
        require(not any(obj.entries for obj in (*engine.checks.values(),
                                                *engine.recheck.values(), *engine.history.values())))
