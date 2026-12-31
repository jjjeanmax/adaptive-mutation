"""Compare predictions only after verifying their fixed digest."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture382 import ARMS, a, forecast, model, require, seal, verify_or_write
from calibration369 import safe


def labelled():
    for path, pin in a.PINS.items():
        name = Path(path).stem
        if name not in ('r04','r05'):
            continue
        raw = safe(a.BASE/path).read_bytes()
        require(sha256(raw).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(raw)):
            if rec['split']=='test':
                lines = [[],[]]
                for r in rec['rows']:
                    side = ('legit','agent').index(r[5])
                    require(r[6] in range(6) and (side or r[6]==0))
                    lines[side].append((r[6],a.operation(r),(r[0],r[1],r[3])))
                yield name,rec['miss'],lines


def score(rows, pinned):
    require(seal(rows)==pinned)
    summaries = defaultdict(lambda:defaultdict(Counter))
    phases = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(Counter)
    changes = defaultdict(Counter)
    for (name,group,miss,lengths,pairs),(source,loss,lines) in zip(rows,labelled(),strict=True):
        require((source,loss,tuple(map(len,lines)))==(name,miss,lengths))
        require(len(pairs)==min(lengths) and (group=='paired')==bool(pairs))
        counts[name].update(records=1, paired=bool(pairs), dropped=miss, eligible=sum(lengths),
                            pairs=len(pairs), remainder=sum(lengths)-2*len(pairs))
        for i, (pred, data) in enumerate(zip(pairs,zip(*lines),strict=True)):
            (x,u,p),(y,v,q)=data
            targets=(1<<x,1<<y)
            diff=x!=y
            switch = i>0 and lines[1][i-1][0]!=y
            tags=['all']
            if switch:
                tags.append('transition')
            if u==v:
                require(pred[0][0].phases==pred[1][0].phases)
                tags.append('same_op')
                if p==q:
                    tags.append('same_path')
                if diff:
                    tags.extend(('contrast',name+'_contrast'))
                    if p==q:
                        tags.append('strict')
                    if switch:
                        tags.append('contrast_transition')
            if p==q:
                require(u==v)
            outcomes={}
            for arm,answers in zip(ARMS,zip(*pred,strict=True),strict=True):
                alone = joint = 0
                for side, (target, (mask,key)) in enumerate(zip(targets,answers,strict=True)):
                    right = key==side
                    good = mask==target
                    both = good and right
                    lost = not (target & mask)
                    alone += good
                    joint += both
                    d=dict(n=1, correct=good, excluded=lost, assigned=right,
                           wrong_lane=key is not None and not right, joint=both)
                    for tag in tags:
                        summaries[tag][arm].update(d)
                    if arm in ('known','tail_bad','selected_bad','selected_loss_bad','wrong_source'):
                        for tag in ('all','contrast','strict','transition'):
                            if tag in tags and (tag!='transition' or side):
                                phases[tag+'/q'+str(data[side][0])][arm].update(d)
                for tag in tags:
                    summaries[tag][arm].update(pairs=1, both_correct=alone==2,
                                               both_joint=joint==2)
                outcomes[arm]=joint==2
            for tag in tags:
                for base,main in [('tail_bad','selected_bad'),('tail_loss_bad','selected_loss_bad')]:
                    changes[tag+'/'+main].update(gain=outcomes[main] and not outcomes[base],
                                                  loss=outcomes[base] and not outcomes[main])
    simple = lambda mapping:{k:dict(v) for k,v in mapping.items()}
    return dict(seal=pinned['forecasts'],counts=dict(counts),paired=simple(summaries),
                phases=simple(phases),difference=dict(changes))


if __name__=='__main__':
    pin=json.loads((HERE/'seal382.json').read_bytes())
    outcome=score(list(forecast(model())),pin)
    verify_or_write('results382.json',outcome)
    print(outcome['counts'])
    for k in ('all','contrast','strict','transition'):
        print(k,outcome['paired'].get(k,{}).get('selected_bad'))
