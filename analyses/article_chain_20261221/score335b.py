"""Aggregate offsets independently of arrival order. Only score sealed masks."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture335b import ARMS, cap, cases, check, digest, drop, pins
from score335 import measure, passed


def score(directory,old):
    seal = json.loads((HERE/'seal335b.json').read_bytes())
    f = directory/'forecasts335b.json'
    check(seal['forecasts']==digest(f) and seal['code']==pins(directory,old))
    data = json.loads(f.read_bytes())
    previous = json.loads((directory/'forecasts335.json').read_bytes())['grid']
    result = defaultdict(Counter)
    for key,pair,_,rotation in cases(old):
        check(pair[1][rotation][1]==3 and pair[1][rotation-1][1]==2)
        for mode in range(7):
            if mode==6:
                answers = previous[key+'/0/0']
                groups = ['original']
            else:
                answers = data.pop(f'{key}/{mode}')
                groups = [str(mode)]
                if mode<4:
                    groups.append('hit' if drop(mode,1,rotation,rotation) else 'other')
            for k in ARMS:
                byq = defaultdict(Counter)
                for seq,packed in zip(pair,answers[k],strict=True):
                    for (_,q,_),v in zip(seq,cap.unpack(packed),strict=True):
                        measure(byq,q,v)
                last = cap.unpack(answers[k][1])[rotation:]
                full = last.count(63)
                obs = Counter(records=1,passed=int(passed(byq)),calls=len(last),all_six=full,
                              until_end=int(full==len(last)))
                for q in (3,4,5):
                    obs.update(byq[f'q{q}'])
                check(obs.pop('n')==len(last))
                for name in groups:
                    result[name+'/'+k].update(obs)
    check(not data)
    return result


if __name__=='__main__':
    old,directory = map(Path,sys.argv[1:3])
    target = HERE/'results335b.json'
    result = score(directory,old)
    if sys.argv[3:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    check(json.loads(target.read_bytes())==result)
    print('335b verified')
