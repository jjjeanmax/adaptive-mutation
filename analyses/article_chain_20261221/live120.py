"""Passive paired replay. No phase or role in the worker inputs."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live119
from live119 import pack, parse, require, base, reply
from phase_return_gap import ReturnGap, GapReceiver, MODES


BASE=('agree','confirm','current','renew')
RULES=(*BASE,*MODES)
AUX={'quick':'zero','slow':'slow','checked':'loss','unchecked':'loss'}


def receiver(mode):
    return live119.receiver(mode) if mode in BASE else GapReceiver(mode)


class Combined(live119.Combined):
    def __init__(self):
        super().__init__()
        self.rules={k:r for k,r in self.rules.items() if k in BASE}
        self.gaps={k:ReturnGap(k) for k in MODES}

    def update(self,row):
        plain=dict(row)
        client=plain.pop('returns')
        require(set(client)=={'regular','loss','slow','zero'})
        msg=super().update(plain)
        ids=msg['session'],msg['task']
        tick,final=msg['tick'],msg['final']
        q=msg['responses']['renew'][0][1]
        for name,rule in self.gaps.items():
            batch=client[AUX.get(name,'regular')]
            result=rule.apply(ids,tick,batch,q,msg['source'],final)
            msg['responses'][name]=reply(tick,result,msg['source'])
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
        require(all(v==-1 for v in engine.last.values()))
        require(all(not rule.entries for rule in engine.rules.values()))
        require(not engine.agree.active and not engine.recheck.entries)
        require(not any(obj.entries for obj in engine.gaps.values()))
