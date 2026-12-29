"""Paired counts for the continuation rule. Compare outcomes on exactly the same rows."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture335c import KEYS, b, cap, check, digest, pins
from score335 import measure, passed


def score(directory,old):
    seal = json.loads((HERE/'seal335c.json').read_bytes())
    f = directory/'forecasts335c.json'
    check(seal['forecasts']==digest(f) and seal['code']==pins(directory,old))
    data = json.loads(f.read_bytes())
    result = defaultdict(Counter)
    for key,pair,_,rot in b.cases(old):
        d = int(key.split('/')[1])
        for mode in range(9):
            rows = data.pop(f'{key}/{mode}')
            for k in KEYS:
                for index in (0,1):
                    byq = defaultdict(Counter)
                    obs = Counter(records=1)
                    early = set()
                    for lane,(seq,row) in enumerate(zip(pair,rows[k],strict=True)):
                        masks = cap.unpack(row[index])
                        baseline = cap.unpack(row[0])
                        check(len(masks)==len(baseline)==len(seq))
                        if lane and index:
                            obs['recovered']+=int(bool(row[2]))
                            if row[2]:
                                check(row[2][0]>rot)
                        for j,((t,q,_),v,a) in enumerate(zip(seq,masks,baseline,strict=True)):
                            measure(byq,q,v)
                            if q and t-12*d*(q-1)<250*12 and v==1<<q:
                                early.add(q)
                            if q>=3:
                                bit = 1<<q
                                obs.update(calls=1,correct=int(v==bit),excluded=int(not v&bit),
                                           all_six=int(v==63),gained=int(a!=bit and v==bit),
                                           lost=int(a==bit and v!=bit),
                                           new_ex=int(bool(a&bit) and not v&bit))
                                if j==rot:
                                    obs.update(first=int(v==bit))
                            elif q==0:
                                obs.update(q0_correct=int(v==1),q0_ex=int(not v&1))
                    obs.update(passed=int(passed(byq)),early=len(early))
                    groups = [str(mode)]
                    if mode<4:
                        groups.append('hit' if mode==rot%4 else 'other')
                    for group in groups:
                        result[f'{group}/{k}/{index}'].update(obs)
    check(not data)
    return result


if __name__=='__main__':
    old,directory = map(Path,sys.argv[1:3])
    target = HERE/'results335c.json'
    result = score(directory,old)
    if sys.argv[3:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    check(json.loads(target.read_bytes())==result)
    print('335c verified')
