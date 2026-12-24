"""One passive observation process. Never accepts task labels or reference time."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live96
import measure98 as models
from phase_volume import classify
from phase_replay.blind_windows import pack,parse,require
from phase_early import Early
from phase_competing import Competing,MODES
from choose103 import RULES


class Combined:
    def __init__(self):
        self.features, self.models, self.onset = models.setup()
        self.policies = {m:Competing(m) if m in MODES else Early(m) for m in RULES}
        self.last = {}

    def update(self,row):
        ids = live96.validate(row)
        tick,final = row['tick'],row['final']
        require(self.last.get(ids,3)+1==tick)
        t = tick*.05
        status,y,z,pair,parts = self.features.cut(ids,t,live96.aligned(row['events']),row['sources'])
        answer = classify(self.models,status,y,z,parts,t,constant=True)
        other = self.onset.score(pair)[0]
        cur,onset = models.code(answer.possible),models.code(other)
        p4,p5 = [round(x*1_000_000) for x in answer.probabilities[4:]] or (0,-1)
        replies = {}
        for m,obj in self.policies.items():
            kw = dict(support5=p5) if m in MODES else {}
            replies[m] = obj.update(ids,tick,cur,onset,p4,final=final,
                                     available=all(row['sources'].values()),**kw)
        self.last[ids] = -1 if final else tick
        if final:
            self.features.close(ids)
        return dict(session=ids[0],task=ids[1],tick=tick,final=final,
                    source=status,scores=[cur,onset,p4,p5],responses=replies)


if __name__=='__main__':
    with models.threadpool_limits(limits=1):
        engine = Combined()
        out = sys.stdout.buffer
        out.write(pack('ready'))
        out.flush()
        for line in sys.stdin.buffer:
            require(line.endswith(b'\n'))
            out.write(pack(engine.update(parse(line))))
            out.flush()
        require(all(v==-1 for v in engine.last.values()))
