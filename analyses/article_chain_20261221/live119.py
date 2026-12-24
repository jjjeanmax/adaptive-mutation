"""Shared numeric heads. Evaluate all seven policies before revealing reference labels."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live107 as base
from live107 import pack, parse, require
from live96 import aligned, validate
from phase_monitor import code
from phase_recheck import RecheckMonitor
from phase_renewal import MODES, Renewal, RenewalReceiver, peak, reply
from phase_volume import classify
from phase_early import Early

RULES = ('agree', 'confirm', *MODES)


def receiver(mode):
    return RenewalReceiver(mode) if mode in MODES else base.receiver(mode)


class Combined(RecheckMonitor):
    def __init__(self):
        super().__init__()
        self.rules = {m: Renewal(m) for m in MODES}
        self.agree = Early('agree')

    def update(self, row):
        ids = validate(row)
        tick, final = row['tick'], row['final']
        require(self.last.get(ids,3)+1==tick)
        t = tick*.05
        status,y,z,pair,parts = self.features.cut(ids,t,aligned(row['events']),row['sources'])
        answer = classify(self.models,status,y,z,parts,t,constant=True)
        other = self.onset.score(pair)[0]
        cur, interval = code(answer.possible), code(other)
        p4,p5 = [round(v*1_000_000) for v in answer.probabilities[4:]] or (0,-1)
        main = self.issue(row,ids,tick,status,answer,other,p4,final)
        main.pop('mode')
        responses = dict(confirm=main.pop('responses'))
        responses['agree'] = [list(r) for r in self.agree.update(
            ids,tick,cur,interval,p4,final=final,available=all(row['sources'].values()))]
        top,p = peak(answer.probabilities)
        for k,r in self.rules.items():
            selected = r.decide(ids,tick,cur,interval,top,p,status=status,final=final)
            responses[k] = reply(tick,selected,status)
        return dict(main,responses=responses,scores=[cur,interval,p4,p5],
                    top=top,prob=p)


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
        require(all(v==-1 for v in engine.last.values()))
        require(all(not rule.entries for rule in engine.rules.values()))
        require(not engine.agree.active and not engine.recheck.entries)
